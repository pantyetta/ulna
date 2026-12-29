//! EAP-TLS (RFC 5216, RFC 9190).

use rustls::Error;
use x509_parser::prelude::*;
use zeroize::Zeroizing;

use crate::{
    packet::TYPE_TLS,
    session::FailureReason,
    tls::{Invalid, Received, Tls},
    tls_config::TlsConfig,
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
    Failing(FailureReason, String),
}

pub(crate) enum MethodStep {
    /// Type-Data for the next request.
    Request(Vec<u8>),
    Success {
        msk: Zeroizing<[u8; 64]>,
        identity: Option<String>,
    },
    Failure(FailureReason, String),
}

impl EapTls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, Error> {
        Ok(Self {
            tls: Tls::new(config, max_packet)?,
            state: State::Handshake,
        })
    }

    pub fn handle(&mut self, data: &[u8]) -> Result<MethodStep, Invalid> {
        let received = self.tls.receive(data)?;
        if self.tls.has_pending() {
            return match received {
                Received::Acknowledgement => Ok(MethodStep::Request(self.tls.next_fragment())),
                _ => Err(Invalid),
            };
        }
        match (received, &self.state) {
            (Received::Fragment, _) => Ok(MethodStep::Request(Tls::acknowledgement())),
            // Whatever the peer says after an alert, the outcome is the same.
            (_, State::Failing(reason, detail)) => Ok(MethodStep::Failure(*reason, detail.clone())),
            (Received::Acknowledgement, State::Established { msk, identity }) => {
                Ok(MethodStep::Success {
                    msk: msk.clone(),
                    identity: identity.clone(),
                })
            }
            (Received::Acknowledgement, State::Handshake) => Err(Invalid),
            (Received::Message(message), _) => Ok(self.process(&message)),
        }
    }

    fn process(&mut self, message: &[u8]) -> MethodStep {
        if let Err(error) = self.advance(message) {
            let detail = error.to_string();
            let reason = match error {
                Error::InvalidCertificate(_) | Error::NoCertificatesPresented => {
                    FailureReason::CertificateRejected
                }
                _ => FailureReason::TlsFailed,
            };
            if !self.tls.has_pending() {
                return MethodStep::Failure(reason, detail);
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
            let msk = self.tls.msk(TYPE_TLS)?;
            let identity = self
                .tls
                .connection
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|certificate| certificate_identity(certificate));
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
