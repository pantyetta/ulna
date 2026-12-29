//! What every EAP method has in common. Each has its own module below.

mod eap_md5;
mod eap_peap;
mod eap_tls;
mod eap_ttls;

use ulna_auth::{Login, Method, Reason, Verdict};
use zeroize::Zeroizing;

use self::{eap_md5::EapMd5, eap_peap::EapPeap, eap_tls::EapTls, eap_ttls::EapTtls};
use crate::{
    packet::{Response, TYPE_MD5_CHALLENGE, TYPE_PEAP, TYPE_TLS, TYPE_TTLS},
    refusal::Refusal,
    stage::Stage,
    tls::{
        ClientFiles, ServerFiles, TlsConfig, TlsConfigError,
        fragments::{self, Invalid},
    },
};

/// A method to offer, with all it needs. Cheap to clone.
#[derive(Debug, Clone)]
pub struct MethodConfig(Kind);

#[derive(Debug, Clone)]
enum Kind {
    Md5,
    Tls(TlsConfig),
    Ttls(TlsConfig),
    Peap {
        tls: TlsConfig,
        require_crypto_binding: bool,
    },
}

impl MethodConfig {
    /// For wired networks only: peers cannot tell who asks, and whoever
    /// listens can guess passwords.
    #[must_use]
    pub fn md5() -> Self {
        Self(Kind::Md5)
    }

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
            Kind::Md5 => TYPE_MD5_CHALLENGE,
            Kind::Tls(_) => TYPE_TLS,
            Kind::Ttls(_) => TYPE_TTLS,
            Kind::Peap { .. } => TYPE_PEAP,
        }
    }

    /// Begins the method for the peer that gave this Identity. Also returns
    /// the Type-Data of the first request.
    pub(crate) fn begin(
        &self,
        identity: &[u8],
        max_packet: usize,
    ) -> Result<(Box<dyn EapMethod>, Vec<u8>), Refusal> {
        let tls_failed = |e: rustls::Error| Refusal::new(Reason::TlsFailed, e.to_string());
        let method: Box<dyn EapMethod> = match &self.0 {
            Kind::Md5 => {
                let (method, data) = EapMd5::start(identity)?;
                return Ok((Box::new(method), data));
            }
            Kind::Tls(config) => Box::new(EapTls::new(config, max_packet).map_err(tls_failed)?),
            Kind::Ttls(config) => Box::new(EapTtls::new(config, max_packet).map_err(tls_failed)?),
            Kind::Peap {
                tls,
                require_crypto_binding,
            } => Box::new(
                EapPeap::new(tls, *require_crypto_binding, max_packet).map_err(tls_failed)?,
            ),
        };
        Ok((method, fragments::start()))
    }
}

/// A method in progress.
pub(crate) trait EapMethod: Send {
    /// For the records.
    fn label(&self) -> Method;

    /// What the last response was about, for the records.
    fn stage(&self) -> Stage;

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
        /// `None` if the method makes no keys.
        msk: Option<Zeroizing<[u8; 64]>>,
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
