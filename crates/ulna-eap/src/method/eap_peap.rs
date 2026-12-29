//! PEAPv0 (MS-PEAP, and RFC 9427 for TLS 1.3; design 0008).

mod binding;
mod phase2;
mod tlv;

use rustls::Error;
use ulna_auth::{Method, Reason, Verdict};
use zeroize::Zeroizing;

use self::phase2::{Phase2, Phase2Step};
use super::{EapMethod, MethodStep};
use crate::{
    packet::{Response, TYPE_PEAP},
    refusal::Refusal,
    stage::Stage,
    tls::{
        Event, Tls, TlsConfig, failure_reason,
        fragments::{Invalid, VERSION},
    },
};

pub(super) struct EapPeap {
    tls: Tls,
    require_crypto_binding: bool,
    /// Of the last response.
    identifier: u8,
    state: State,
}

enum State {
    Handshake,
    /// The end of the handshake is on its way to the peer.
    Connected,
    Tunnel {
        phase2: Phase2,
        /// The caller is checking a login.
        checking: bool,
    },
    /// An alert is on its way to the peer.
    Failing(Reason, String),
}

impl EapPeap {
    pub fn new(
        config: &TlsConfig,
        require_crypto_binding: bool,
        max_packet: usize,
    ) -> Result<Self, Error> {
        Ok(Self {
            tls: Tls::new(config, max_packet)?,
            require_crypto_binding,
            identifier: 0,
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
        match self.state {
            State::Tunnel { .. } => {
                let plaintext = self.tls.plaintext();
                Ok(self.phase2(|phase2, identifier| phase2.receive(identifier, &plaintext)))
            }
            State::Handshake if self.tls.connection.is_handshaking() => {
                if self.tls.has_pending() {
                    Ok(MethodStep::Request(self.tls.next_fragment()))
                } else {
                    Err(Error::General("incomplete TLS message".into()))
                }
            }
            // With TLS 1.2 the server has the last word of the handshake.
            State::Handshake if self.tls.has_pending() => {
                self.state = State::Connected;
                Ok(MethodStep::Request(self.tls.next_fragment()))
            }
            State::Handshake => self.enter_tunnel(),
            State::Connected | State::Failing(..) => {
                Err(Error::General("unexpected TLS message".into()))
            }
        }
    }

    /// Asks for the Identity. Unlike in EAP-TTLS, the server goes first.
    fn enter_tunnel(&mut self) -> Result<MethodStep, Error> {
        let msk = self.msk()?;
        let mut tunnel_key = Zeroizing::new([0; 40]);
        for (to, from) in tunnel_key.iter_mut().zip(msk.iter()) {
            *to = *from;
        }
        let (phase2, first) = Phase2::start(tunnel_key, self.require_crypto_binding);
        self.state = State::Tunnel {
            phase2,
            checking: false,
        };
        self.tls.send(&first)?;
        Ok(MethodStep::Request(self.tls.next_fragment()))
    }

    fn msk(&self) -> Result<Zeroizing<[u8; 64]>, Error> {
        self.tls.msk(TYPE_PEAP, b"client EAP encryption")
    }

    /// Lets the authentication in the tunnel take a step.
    fn phase2(
        &mut self,
        advance: impl FnOnce(&mut Phase2, u8) -> Result<Phase2Step, Refusal>,
    ) -> MethodStep {
        let State::Tunnel { phase2, checking } = &mut self.state else {
            return MethodStep::failure(Reason::InvalidEapPacket, "there is no tunnel yet");
        };
        self.tls.stage = if phase2.user().is_empty() {
            Stage::InnerIdentity
        } else {
            Stage::InnerConfirmation
        };
        let step = advance(phase2, self.identifier);
        *checking = matches!(step, Ok(Phase2Step::Check(_)));
        let user = phase2.user();
        let identity = (!user.is_empty()).then(|| ulna_auth::readable(user));
        match step {
            Ok(Phase2Step::Send(data)) => match self.tls.send(&data) {
                Ok(()) => MethodStep::Request(self.tls.next_fragment()),
                Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
            },
            Ok(Phase2Step::Check(login)) => MethodStep::Authenticate(login),
            Ok(Phase2Step::Success(msk)) => match msk.map_or_else(|| self.msk(), Ok) {
                Ok(msk) => MethodStep::Success {
                    msk: Some(msk),
                    identity,
                },
                Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
            },
            Err(refusal) => MethodStep::refusal(refusal, identity),
        }
    }
}

impl EapMethod for EapPeap {
    fn label(&self) -> Method {
        match &self.state {
            State::Tunnel { phase2, .. } => phase2.label(),
            _ => Method::EapPeap,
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
            // MS-PEAP section 3.1.5.3.
            return Ok(MethodStep::failure(
                Reason::MethodRefused,
                "the peer uses an unknown PEAP version",
            ));
        }
        if matches!(self.state, State::Tunnel { checking: true, .. }) {
            return Err(Invalid);
        }
        let event = self.tls.receive(response.data)?;
        self.identifier = response.identifier;
        Ok(match (event, &self.state) {
            (Event::Continue(data), _) => MethodStep::Request(data),
            // Whatever the peer says after an alert, the outcome is the same.
            (_, State::Failing(reason, detail)) => MethodStep::failure(*reason, detail.clone()),
            (Event::Acknowledged, State::Connected) => match self.enter_tunnel() {
                Ok(step) => step,
                Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
            },
            (Event::Acknowledged, _) => return Err(Invalid),
            (Event::Message(message), _) => self.process(&message),
        })
    }

    fn authenticated(&mut self, verdict: Verdict) -> MethodStep {
        self.phase2(|phase2, identifier| phase2.checked(identifier, verdict))
    }
}
