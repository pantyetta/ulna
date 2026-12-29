//! One EAP conversation, from Identity to Success or Failure.

use zeroize::Zeroizing;

use crate::{
    eap_tls::{EapTls, MethodStep},
    packet::{self, Response, TYPE_IDENTITY, TYPE_NAK, TYPE_TLS},
    tls::Tls,
    tls_config::TlsConfig,
};

/// RFC 3579 section 2.2 recommends this limit.
const MAX_INVALID: u8 = 5;
const MAX_ROUNDS: u8 = 100;
/// Smaller limits would need more rounds than allowed.
const MIN_PACKET: usize = 128;

#[derive(Debug, Clone)]
pub struct Config {
    pub tls: TlsConfig,
    /// The largest EAP packet to send.
    pub fragment_size: usize,
}

pub struct Session {
    config: Config,
    phase: Phase,
    identifier: u8,
    last_request: Vec<u8>,
    invalid: u8,
    rounds: u8,
}

enum Phase {
    Identity,
    Tls(Box<EapTls>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// Malformed, or too many packets that made no sense.
    InvalidPacket,
    /// The peer wants a method that is not offered.
    MethodRefused,
    TlsFailed,
    CertificateRejected,
}

/// What to send next.
pub enum Step {
    Request(Vec<u8>),
    /// The response made no sense: the previous request again.
    Repeat(Vec<u8>),
    Success {
        packet: Vec<u8>,
        msk: Zeroizing<[u8; 64]>,
        /// From the verified certificate, unlike the EAP Identity.
        identity: Option<String>,
    },
    Failure {
        packet: Vec<u8>,
        reason: FailureReason,
        /// For the log.
        detail: String,
    },
}

impl Session {
    /// Starts with the first EAP packet; an empty one asks the server to
    /// request the Identity. `mtu` is what the client can carry.
    #[must_use]
    pub fn start(config: &Config, first: &[u8], mtu: Option<usize>) -> (Self, Step) {
        let mut config = config.clone();
        if let Some(mtu) = mtu {
            config.fragment_size = config.fragment_size.min(mtu);
        }
        config.fragment_size = config.fragment_size.max(MIN_PACKET);
        let mut session = Self {
            config,
            phase: Phase::Identity,
            identifier: 0,
            last_request: Vec::new(),
            invalid: 0,
            rounds: 0,
        };
        let step = if first.is_empty() {
            session.request(TYPE_IDENTITY, &[])
        } else {
            match Response::parse(first) {
                Some(r) if r.kind == TYPE_IDENTITY => {
                    session.identifier = r.identifier;
                    session.start_tls()
                }
                _ => {
                    session.identifier = first.get(1).copied().unwrap_or(0);
                    session.fail(
                        FailureReason::InvalidPacket,
                        "the conversation must start with an Identity",
                    )
                }
            }
        };
        (session, step)
    }

    /// Takes the response to the previous request.
    #[must_use]
    pub fn respond(&mut self, packet: &[u8]) -> Step {
        self.rounds += 1;
        if self.rounds > MAX_ROUNDS {
            return self.fail(FailureReason::InvalidPacket, "too many round trips");
        }
        let Some(response) = Response::parse(packet).filter(|r| r.identifier == self.identifier)
        else {
            return self.repeat();
        };
        let step = match (&mut self.phase, response.kind) {
            (Phase::Identity, TYPE_IDENTITY) => return self.start_tls(),
            (Phase::Tls(_), TYPE_NAK) => {
                let wanted = format!("the peer asked for EAP types {:?}", response.data);
                return self.fail(FailureReason::MethodRefused, &wanted);
            }
            (Phase::Tls(method), TYPE_TLS) => method.handle(response.data),
            _ => return self.repeat(),
        };
        match step {
            Ok(MethodStep::Request(data)) => self.request(TYPE_TLS, &data),
            Ok(MethodStep::Success { msk, identity }) => Step::Success {
                packet: packet::success(self.identifier),
                msk,
                identity,
            },
            Ok(MethodStep::Failure(reason, detail)) => self.fail(reason, &detail),
            Err(_) => self.repeat(),
        }
    }

    fn start_tls(&mut self) -> Step {
        match EapTls::new(&self.config.tls, self.config.fragment_size) {
            Ok(method) => {
                self.phase = Phase::Tls(Box::new(method));
                self.request(TYPE_TLS, &Tls::start())
            }
            Err(e) => self.fail(FailureReason::TlsFailed, &e.to_string()),
        }
    }

    fn request(&mut self, kind: u8, data: &[u8]) -> Step {
        self.identifier = self.identifier.wrapping_add(1);
        self.last_request = packet::request(self.identifier, kind, data);
        Step::Request(self.last_request.clone())
    }

    fn repeat(&mut self) -> Step {
        self.invalid += 1;
        if self.invalid > MAX_INVALID {
            return self.fail(FailureReason::InvalidPacket, "too many invalid EAP packets");
        }
        Step::Repeat(self.last_request.clone())
    }

    fn fail(&self, reason: FailureReason, detail: &str) -> Step {
        Step::Failure {
            packet: packet::failure(self.identifier),
            reason,
            detail: detail.to_owned(),
        }
    }
}
