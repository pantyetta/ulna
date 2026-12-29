//! EAP-TTLSv0 (RFC 5281, and RFC 9427 for TLS 1.3; design 0007).

mod avp;
mod phase2;

use rustls::Error;
use ulna_auth::{Method, Reason, Verdict};

use self::phase2::{Phase2, Phase2Step};
use super::{EapMethod, MethodStep};
use crate::{
    packet::{Response, TYPE_TTLS},
    refusal::Refusal,
    stage::Stage,
    tls::{
        Event, Tls, TlsConfig, failure_reason,
        fragments::{self, Invalid, VERSION},
    },
};

pub(super) struct EapTtls {
    tls: Tls,
    state: State,
}

enum State {
    Handshake,
    Tunnel {
        phase2: Phase2,
        /// The caller is checking a login.
        checking: bool,
    },
    /// An alert is on its way to the peer.
    Failing(Reason, String),
}

impl EapTtls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, Error> {
        Ok(Self {
            tls: Tls::new(config, max_packet)?,
            state: State::Handshake,
        })
    }

    fn process(&mut self, message: &[u8]) -> MethodStep {
        match self.advance(message) {
            Ok(step) => step,
            Err(error) => {
                let (reason, detail) = (failure_reason(&error), error.to_string());
                if !self.tls.has_pending() {
                    return MethodStep::failure(reason, detail);
                }
                self.state = State::Failing(reason, detail);
                MethodStep::Request(self.tls.next_fragment())
            }
        }
    }

    fn advance(&mut self, message: &[u8]) -> Result<MethodStep, Error> {
        self.tls.process(message)?;
        let mut entered = false;
        if matches!(self.state, State::Handshake) {
            if self.tls.connection.is_handshaking() {
                return if self.tls.has_pending() {
                    Ok(MethodStep::Request(self.tls.next_fragment()))
                } else {
                    Err(Error::General("incomplete TLS message".into()))
                };
            }
            self.state = State::Tunnel {
                phase2: Phase2::new(self.implicit_challenge()?),
                checking: false,
            };
            entered = true;
        }
        // RFC 9427 section 3: with TLS 1.3, the peer's first data arrives
        // together with the end of the handshake.
        let plaintext = self.tls.plaintext();
        if plaintext.is_empty() && entered {
            let data = if self.tls.has_pending() {
                self.tls.next_fragment()
            } else {
                fragments::acknowledgement()
            };
            return Ok(MethodStep::Request(data));
        }
        Ok(self.phase2(|phase2| phase2.receive(&plaintext)))
    }

    /// Lets the authentication in the tunnel take a step.
    fn phase2(
        &mut self,
        advance: impl FnOnce(&mut Phase2) -> Result<Phase2Step, Refusal>,
    ) -> MethodStep {
        let State::Tunnel { phase2, checking } = &mut self.state else {
            return MethodStep::failure(Reason::InvalidEapPacket, "there is no tunnel yet");
        };
        self.tls.stage = if phase2.user().is_empty() {
            Stage::InnerIdentity
        } else {
            Stage::InnerConfirmation
        };
        let step = advance(phase2);
        *checking = matches!(step, Ok(Phase2Step::Check(_)));
        let user = phase2.user();
        let identity = (!user.is_empty()).then(|| ulna_auth::readable(user));
        match step {
            Ok(Phase2Step::Send(data)) => match self.tls.send(&data) {
                Ok(()) => MethodStep::Request(self.tls.next_fragment()),
                Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
            },
            Ok(Phase2Step::Check(login)) => MethodStep::Authenticate(login),
            Ok(Phase2Step::Success) => match self.tls.msk(TYPE_TTLS, b"ttls keying material") {
                Ok(msk) => MethodStep::Success {
                    msk: Some(msk),
                    identity,
                },
                Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
            },
            Err(refusal) => MethodStep::refusal(refusal, identity),
        }
    }

    /// RFC 5281 section 11.1 and RFC 9427 section 2.4.
    fn implicit_challenge(&self) -> Result<[u8; 17], Error> {
        self.tls
            .connection
            .export_keying_material([0; 17], b"ttls challenge", None)
    }
}

impl EapMethod for EapTtls {
    fn label(&self) -> Method {
        match &self.state {
            State::Tunnel { phase2, .. } => phase2.label(),
            _ => Method::EapTtls,
        }
    }

    fn stage(&self) -> Stage {
        self.tls.stage
    }

    fn failing(&self) -> Option<Reason> {
        match &self.state {
            State::Failing(reason, _) => Some(*reason),
            State::Tunnel { phase2, .. } => phase2.failing(),
            _ => None,
        }
    }

    fn handle(&mut self, response: &Response<'_>) -> Result<MethodStep, Invalid> {
        if (response.data.first()).is_some_and(|flags| flags & VERSION != 0) {
            // RFC 5281 section 9.2.1.
            return Ok(MethodStep::failure(
                Reason::MethodRefused,
                "the peer uses an unknown EAP-TTLS version",
            ));
        }
        if matches!(self.state, State::Tunnel { checking: true, .. }) {
            return Err(Invalid);
        }
        let event = self.tls.receive(response.data)?;
        Ok(match (event, &self.state) {
            (Event::Continue(data), _) => MethodStep::Request(data),
            // Whatever the peer says after an alert, the outcome is the same.
            (_, State::Failing(reason, detail)) => MethodStep::failure(*reason, detail.clone()),
            (Event::Acknowledged, State::Tunnel { .. }) => self.phase2(|p| p.acknowledged()),
            (Event::Acknowledged, State::Handshake) => return Err(Invalid),
            (Event::Message(message), _) => self.process(&message),
        })
    }

    fn authenticated(&mut self, verdict: Verdict) -> MethodStep {
        self.phase2(|phase2| phase2.checked(verdict))
    }
}
