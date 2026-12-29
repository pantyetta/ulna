//! What every EAP method has in common. Each has its own module below.

mod eap_peap;
mod eap_tls;
mod eap_ttls;

use ulna_auth::{Login, Method, Reason, Verdict};
use zeroize::Zeroizing;

use self::{eap_peap::EapPeap, eap_tls::EapTls, eap_ttls::EapTtls};
use crate::{
    inner::Refusal,
    packet::{Response, TYPE_PEAP, TYPE_TLS, TYPE_TTLS},
    tls::{ClientFiles, ServerFiles, TlsConfig, TlsConfigError, fragments::Invalid},
};

/// A method to offer, with all it needs. Cheap to clone.
#[derive(Debug, Clone)]
pub struct MethodConfig(Kind);

#[derive(Debug, Clone)]
enum Kind {
    Tls(TlsConfig),
    Ttls(TlsConfig),
    Peap {
        tls: TlsConfig,
        require_crypto_binding: bool,
    },
}

impl MethodConfig {
    pub fn tls(server: &ServerFiles<'_>, client: &ClientFiles<'_>) -> Result<Self, TlsConfigError> {
        TlsConfig::with_client_certificates(server, client).map(|c| Self(Kind::Tls(c)))
    }

    pub fn ttls(server: &ServerFiles<'_>) -> Result<Self, TlsConfigError> {
        TlsConfig::without_client_certificates(server).map(|c| Self(Kind::Ttls(c)))
    }

    /// Without cryptobinding, which old peers lack, an attacker can pass on
    /// an authentication that a user began elsewhere.
    pub fn peap(
        server: &ServerFiles<'_>,
        require_crypto_binding: bool,
    ) -> Result<Self, TlsConfigError> {
        Ok(Self(Kind::Peap {
            tls: TlsConfig::without_client_certificates(server)?,
            require_crypto_binding,
        }))
    }

    pub(crate) fn eap_type(&self) -> u8 {
        match self.0 {
            Kind::Tls(_) => TYPE_TLS,
            Kind::Ttls(_) => TYPE_TTLS,
            Kind::Peap { .. } => TYPE_PEAP,
        }
    }

    pub(crate) fn begin(&self, max_packet: usize) -> Result<Box<dyn EapMethod>, rustls::Error> {
        Ok(match &self.0 {
            Kind::Tls(config) => Box::new(EapTls::new(config, max_packet)?),
            Kind::Ttls(config) => Box::new(EapTtls::new(config, max_packet)?),
            Kind::Peap {
                tls,
                require_crypto_binding,
            } => Box::new(EapPeap::new(tls, *require_crypto_binding, max_packet)?),
        })
    }
}

/// A method in progress.
pub(crate) trait EapMethod: Send {
    /// For the records.
    fn label(&self) -> Method;

    /// Why the conversation is about to fail, once the peer has been told.
    fn failing(&self) -> Option<Reason>;

    /// Takes a response of the method's own type.
    fn handle(&mut self, response: &Response<'_>) -> Result<MethodStep, Invalid>;

    /// Takes the answer to [`MethodStep::Authenticate`].
    fn authenticated(&mut self, _verdict: Verdict) -> MethodStep {
        MethodStep::failure(Reason::InvalidEapPacket, "nothing was to be authenticated")
    }
}

pub(crate) enum MethodStep {
    /// Type-Data for the next request.
    Request(Vec<u8>),
    Authenticate(Login),
    Success {
        msk: Zeroizing<[u8; 64]>,
        identity: Option<String>,
    },
    Failure {
        reason: Reason,
        detail: Option<String>,
        identity: Option<String>,
    },
}

impl MethodStep {
    fn failure(reason: Reason, detail: impl Into<String>) -> Self {
        Self::Failure {
            reason,
            detail: Some(detail.into()),
            identity: None,
        }
    }

    fn refusal(Refusal(reason, detail): Refusal, identity: Option<String>) -> Self {
        Self::Failure {
            reason,
            detail: (!detail.is_empty()).then_some(detail),
            identity,
        }
    }
}
