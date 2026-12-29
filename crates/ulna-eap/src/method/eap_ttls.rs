//! EAP-TTLSv0 (RFC 5281, and RFC 9427 for TLS 1.3; design 0007).

mod avp;
mod inner;

use rustls::Error;
use ulna_auth::{Method, Reason};

use self::inner::{Inner, InnerStep, Refusal};
use super::{EapMethod, MethodStep};
use crate::{
    packet::TYPE_TTLS,
    tls::{
        Event, Tls, TlsConfig, failure_reason,
        fragments::{self, Invalid},
    },
};

/// The version in the Flags octet; only 0 exists.
const VERSION: u8 = 0x07;

pub(super) struct EapTtls {
    tls: Tls,
    state: State,
    label: Method,
}

enum State {
    Handshake,
    Tunnel(Inner),
    /// The caller is checking the login of this user.
    Checking(String),
    /// An alert is on its way to the peer.
    Failing(Reason, String),
}

impl EapTtls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, Error> {
        Ok(Self {
            tls: Tls::new(config, max_packet)?,
            state: State::Handshake,
            label: Method::EapTtls,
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
            self.state = State::Tunnel(Inner::new(self.implicit_challenge()?));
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
        let State::Tunnel(inner) = &mut self.state else {
            return Err(Error::General("unexpected TLS message".into()));
        };
        let step = inner.receive(&plaintext);
        self.label = inner.label();
        match step {
            Ok(InnerStep::Send(data)) => {
                self.tls.send(&data)?;
                Ok(MethodStep::Request(self.tls.next_fragment()))
            }
            Ok(InnerStep::Check(login)) => {
                self.state = State::Checking(login.user.escape_ascii().to_string());
                Ok(MethodStep::Authenticate(login))
            }
            Err(Refusal(reason, detail)) => Ok(MethodStep::failure(reason, detail)),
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
        self.label
    }

    fn handle(&mut self, data: &[u8]) -> Result<MethodStep, Invalid> {
        if data.first().is_some_and(|flags| flags & VERSION != 0) {
            // RFC 5281 section 9.2.1.
            return Ok(MethodStep::failure(
                Reason::MethodRefused,
                "the peer uses an unknown EAP-TTLS version",
            ));
        }
        if matches!(self.state, State::Checking(_)) {
            return Err(Invalid);
        }
        let event = self.tls.receive(data)?;
        Ok(match (event, &self.state) {
            (Event::Continue(data), _) => MethodStep::Request(data),
            // Whatever the peer says after an alert, the outcome is the same.
            (_, State::Failing(reason, detail)) => MethodStep::failure(*reason, detail.clone()),
            // RFC 9427 section 2.4.1: a tunnel alone proves nothing.
            (Event::Acknowledged, State::Tunnel(_)) => MethodStep::failure(
                Reason::NoCredentials,
                "the peer did not authenticate inside the tunnel",
            ),
            (Event::Acknowledged, _) => return Err(Invalid),
            (Event::Message(message), _) => self.process(&message),
        })
    }

    fn authenticated(&mut self, result: Reason) -> MethodStep {
        let State::Checking(user) = &self.state else {
            return MethodStep::failure(Reason::InvalidEapPacket, "no login was being checked");
        };
        let identity = Some(user.clone());
        if result != Reason::Ok {
            return MethodStep::Failure {
                reason: result,
                detail: None,
                identity,
            };
        }
        match self.tls.msk(TYPE_TTLS, b"ttls keying material") {
            Ok(msk) => MethodStep::Success { msk, identity },
            Err(e) => MethodStep::failure(Reason::TlsFailed, e.to_string()),
        }
    }
}
