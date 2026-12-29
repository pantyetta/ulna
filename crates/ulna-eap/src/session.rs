//! One EAP conversation, from Identity to Success or Failure.

use ulna_auth::{Login, Method, Reason, Verdict};
use zeroize::Zeroizing;

use crate::{
    method::{EapMethod, MethodConfig, MethodStep},
    packet::{self, Response, TYPE_IDENTITY, TYPE_NAK},
    refusal::Refusal,
    stage::Stage,
};

/// RFC 3579 section 2.2 recommends this limit.
const MAX_INVALID: u8 = 5;
const MAX_ROUNDS: u8 = 100;
/// Smaller limits would need more rounds than allowed.
const MIN_PACKET: usize = 128;

#[derive(Debug, Clone)]
pub struct Config {
    /// In the order of preference.
    pub methods: Vec<MethodConfig>,
    /// The largest EAP packet to send.
    pub fragment_size: usize,
}

pub struct Session {
    /// Methods not offered yet.
    methods: Vec<MethodConfig>,
    fragment_size: usize,
    /// As the peer claims, unprotected.
    identity: Vec<u8>,
    phase: Phase,
    stage: Stage,
    identifier: u8,
    last_request: Vec<u8>,
    invalid: u8,
    rounds: u8,
}

enum Phase {
    Identity,
    Method {
        method: Box<dyn EapMethod>,
        eap_type: u8,
        /// The peer has accepted the method by answering it.
        begun: bool,
    },
}

/// What to do next.
pub enum Step {
    /// Send this.
    Request(Vec<u8>),
    /// The response made no sense: send the previous request again.
    Repeat(Vec<u8>),
    /// Check this login, then call [`Session::authenticated`].
    Authenticate(Login),
    Success {
        packet: Vec<u8>,
        /// `None` if the method makes no keys.
        msk: Option<Zeroizing<[u8; 64]>>,
        /// Who was authenticated, unlike the EAP Identity.
        identity: Option<String>,
    },
    Failure {
        packet: Vec<u8>,
        reason: Reason,
        /// For the log.
        detail: Option<String>,
        /// Who the peer claimed to be inside a tunnel.
        identity: Option<String>,
    },
}

impl Session {
    /// Starts with the first EAP packet; an empty one asks the server to
    /// request the Identity. `mtu` is what the client can carry.
    #[must_use]
    pub fn start(config: &Config, first: &[u8], mtu: Option<usize>) -> (Self, Step) {
        let fragment_size = config.fragment_size.min(mtu.unwrap_or(usize::MAX));
        let mut session = Self {
            methods: config.methods.clone(),
            fragment_size: fragment_size.max(MIN_PACKET),
            identity: Vec::new(),
            phase: Phase::Identity,
            stage: Stage::Identity,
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
                    session.identity = r.data.to_vec();
                    session.offer(|_| true, "no EAP method is configured")
                }
                _ => {
                    session.identifier = first.get(1).copied().unwrap_or(0);
                    session.fail(
                        Reason::InvalidEapPacket,
                        "the conversation must start with an Identity",
                    )
                }
            }
        };
        (session, step)
    }

    /// The method in progress, for the records.
    #[must_use]
    pub fn method(&self) -> Method {
        match &self.phase {
            Phase::Identity => Method::Eap,
            Phase::Method { method, .. } => method.label(),
        }
    }

    /// What the last response was about, for the records.
    #[must_use]
    pub fn stage(&self) -> Stage {
        self.stage
    }

    /// Why the conversation is about to fail. The peer has been told, and may
    /// leave without the answer that would bring a [`Step::Failure`].
    #[must_use]
    pub fn failing(&self) -> Option<Reason> {
        match &self.phase {
            Phase::Identity => None,
            Phase::Method { method, .. } => method.failing(),
        }
    }

    /// Takes the response to the previous request.
    #[must_use]
    pub fn respond(&mut self, packet: &[u8]) -> Step {
        self.rounds += 1;
        if self.rounds > MAX_ROUNDS {
            return self.fail(Reason::InvalidEapPacket, "too many round trips");
        }
        let Some(response) = Response::parse(packet).filter(|r| r.identifier == self.identifier)
        else {
            return self.repeat();
        };
        match &mut self.phase {
            Phase::Identity if response.kind == TYPE_IDENTITY => {
                self.identity = response.data.to_vec();
                self.stage = Stage::Identity;
                self.offer(|_| true, "no EAP method is configured")
            }
            // RFC 3748 section 2.1: no change of method once it has begun.
            Phase::Method { begun: false, .. } if response.kind == TYPE_NAK => {
                self.stage = Stage::MethodChange;
                let wanted = response.data;
                let detail = format!("the peer asked for EAP types {wanted:?}");
                self.offer(|eap_type| wanted.contains(&eap_type), &detail)
            }
            Phase::Method {
                method,
                eap_type,
                begun,
            } if response.kind == *eap_type => match method.handle(&response) {
                Ok(step) => {
                    *begun = true;
                    self.stage = match step {
                        MethodStep::Authenticate(_) => Stage::Login,
                        _ => method.stage(),
                    };
                    self.apply(step)
                }
                Err(_) => self.repeat(),
            },
            _ => self.repeat(),
        }
    }

    /// Takes the answer to [`Step::Authenticate`].
    #[must_use]
    pub fn authenticated(&mut self, verdict: Verdict) -> Step {
        match &mut self.phase {
            Phase::Method { method, .. } => {
                let step = method.authenticated(verdict);
                self.apply(step)
            }
            Phase::Identity => self.fail(Reason::InvalidEapPacket, "no method has begun"),
        }
    }

    /// Offers the first remaining method that is acceptable.
    fn offer(&mut self, acceptable: impl Fn(u8) -> bool, otherwise: &str) -> Step {
        let next = (self.methods.iter()).position(|m| acceptable(m.eap_type()));
        let Some(next) = next else {
            return self.fail(Reason::MethodRefused, otherwise);
        };
        let config = self.methods.remove(next);
        match config.begin(&self.identity, self.fragment_size) {
            Ok((method, data)) => {
                let eap_type = config.eap_type();
                self.phase = Phase::Method {
                    method,
                    eap_type,
                    begun: false,
                };
                self.request(eap_type, &data)
            }
            Err(Refusal(reason, detail)) => self.fail(reason, &detail),
        }
    }

    fn apply(&mut self, step: MethodStep) -> Step {
        match step {
            MethodStep::Request(data) => {
                let eap_type = match self.phase {
                    Phase::Identity => TYPE_IDENTITY,
                    Phase::Method { eap_type, .. } => eap_type,
                };
                self.request(eap_type, &data)
            }
            MethodStep::Authenticate(login) => Step::Authenticate(login),
            MethodStep::Success { msk, identity } => Step::Success {
                packet: packet::success(self.identifier),
                msk,
                identity,
            },
            MethodStep::Failure {
                reason,
                detail,
                identity,
            } => Step::Failure {
                packet: packet::failure(self.identifier),
                reason,
                detail,
                identity,
            },
        }
    }

    fn request(&mut self, kind: u8, data: &[u8]) -> Step {
        self.identifier = self.identifier.wrapping_add(1);
        self.last_request = packet::request(self.identifier, kind, data);
        Step::Request(self.last_request.clone())
    }

    fn repeat(&mut self) -> Step {
        self.stage = Stage::Invalid;
        self.invalid += 1;
        if self.invalid > MAX_INVALID {
            return self.fail(Reason::InvalidEapPacket, "too many invalid EAP packets");
        }
        Step::Repeat(self.last_request.clone())
    }

    fn fail(&self, reason: Reason, detail: &str) -> Step {
        Step::Failure {
            packet: packet::failure(self.identifier),
            reason,
            detail: Some(detail.to_owned()),
            identity: None,
        }
    }
}
