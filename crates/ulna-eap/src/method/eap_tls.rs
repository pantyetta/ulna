//! EAP-TLS (RFC 5216, RFC 9190).

use rustls::Error;
use ulna_auth::{Method, Reason};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

use super::{EapMethod, MethodStep};
use crate::{
    packet::{Response, TYPE_TLS},
    tls::{Event, Tls, TlsConfig, failure_reason, fragments::Invalid},
};

pub(crate) struct EapTls {
    tls: Tls,
    state: State,
}

enum State {
    Handshake,
    /// Everything is verified; the peer has yet to acknowledge.
    Established {
        msk: Zeroizing<[u8; 64]>,
        identity: Option<String>,
    },
    /// An alert is on its way to the peer.
    Failing(Reason, String),
}

impl EapTls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, Error> {
        Ok(Self {
            tls: Tls::new(config, max_packet)?,
            state: State::Handshake,
        })
    }

    fn process(&mut self, message: &[u8]) -> MethodStep {
        if let Err(error) = self.advance(message) {
            let (reason, detail) = (failure_reason(&error), error.to_string());
            if !self.tls.has_pending() {
                return MethodStep::Failure {
                    reason,
                    detail: Some(detail),
                    identity: None,
                };
            }
            self.state = State::Failing(reason, detail);
        }
        MethodStep::Request(self.tls.next_fragment())
    }

    fn advance(&mut self, message: &[u8]) -> Result<(), Error> {
        self.tls.process(message)?;
        if matches!(self.state, State::Established { .. }) {
            // Only an alert, which is an error above, could be valid here.
            return Err(Error::General("data after the handshake".into()));
        }
        if !self.tls.connection.is_handshaking() {
            let certificate = (self.tls.connection.peer_certificates())
                .and_then(|chain| chain.first())
                .ok_or(Error::NoCertificatesPresented)?;
            let identity = certificate_identity(certificate);
            let msk = self.tls.msk(TYPE_TLS, b"client EAP encryption")?;
            if self.tls.is_tls13() {
                // The protected success indication (RFC 9190 section 2.5).
                self.tls.send(&[0])?;
            }
            self.state = State::Established { msk, identity };
        }
        if self.tls.has_pending() {
            Ok(())
        } else {
            Err(Error::General("incomplete TLS message".into()))
        }
    }
}

impl EapMethod for EapTls {
    fn label(&self) -> Method {
        Method::EapTls
    }

    fn failing(&self) -> Option<Reason> {
        match &self.state {
            State::Failing(reason, _) => Some(*reason),
            _ => None,
        }
    }

    fn handle(&mut self, response: &Response<'_>) -> Result<MethodStep, Invalid> {
        let event = self.tls.receive(response.data)?;
        Ok(match (event, &self.state) {
            (Event::Continue(data), _) => MethodStep::Request(data),
            // Whatever the peer says after an alert, the outcome is the same.
            (_, State::Failing(reason, detail)) => MethodStep::Failure {
                reason: *reason,
                detail: Some(detail.clone()),
                identity: None,
            },
            (Event::Acknowledged, State::Established { msk, identity }) => MethodStep::Success {
                msk: Some(msk.clone()),
                identity: identity.clone(),
            },
            (Event::Acknowledged, State::Handshake) => return Err(Invalid),
            (Event::Message(message), _) => self.process(&message),
        })
    }
}

/// The first e-mail address or DNS name, otherwise the subject.
fn certificate_identity(der: &[u8]) -> Option<String> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let alternative = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|names| {
            names
                .value
                .general_names
                .iter()
                .find_map(|name| match name {
                    GeneralName::RFC822Name(n) | GeneralName::DNSName(n) => Some((*n).to_owned()),
                    _ => None,
                })
        });
    alternative.or_else(|| Some(certificate.subject().to_string()))
}
