//! The authentication inside the tunnel: EAP without its header, then the
//! exchange of results.

use ulna_auth::{Login, Method, Reason, Verdict};
use zeroize::Zeroizing;

use super::{binding::Binding, tlv};
use crate::{
    inner::{InnerEap, InnerStep, InnerType},
    packet::{Response, TYPE_IDENTITY},
    random::random,
    refusal::Refusal,
};

pub(super) struct Phase2 {
    /// The start of the key material of the tunnel.
    tunnel_key: Zeroizing<[u8; 40]>,
    require_crypto_binding: bool,
    eap: InnerEap,
    state: State,
}

enum State {
    Eap,
    /// The peer has been told that the authentication succeeded.
    Succeeding(Binding),
    /// The peer has been told that it failed.
    Failing(Refusal),
}

pub(super) enum Phase2Step {
    /// Plaintext for the peer.
    Send(Vec<u8>),
    Check(Login),
    /// With the MSK, if it is not that of the tunnel.
    Success(Option<Zeroizing<[u8; 64]>>),
}

impl Phase2 {
    /// Also returns the first plaintext to send.
    pub fn start(tunnel_key: Zeroizing<[u8; 40]>, require_crypto_binding: bool) -> (Self, Vec<u8>) {
        let phase2 = Self {
            tunnel_key,
            require_crypto_binding,
            eap: InnerEap::new(&[InnerType::MsChapV2]),
            state: State::Eap,
        };
        (phase2, vec![TYPE_IDENTITY])
    }

    pub fn label(&self) -> Method {
        match self.eap.method() {
            Some(InnerType::MsChapV2) => Method::EapPeapMsChapV2,
            _ => Method::EapPeap,
        }
    }

    pub fn user(&self) -> &[u8] {
        self.eap.user()
    }

    pub fn failing(&self) -> Option<Reason> {
        match &self.state {
            State::Failing(Refusal(reason, _)) => Some(*reason),
            _ => self.eap.failing(),
        }
    }

    /// `identifier` is that of the outer response, which inner packets share.
    pub fn receive(&mut self, identifier: u8, plaintext: &[u8]) -> Result<Phase2Step, Refusal> {
        match std::mem::replace(&mut self.state, State::Eap) {
            State::Eap => {
                let Some((&kind, data)) = plaintext.split_first() else {
                    return Err(Refusal::new(
                        Reason::InvalidEapPacket,
                        "empty inner EAP packet",
                    ));
                };
                let response = Response {
                    identifier,
                    kind,
                    data,
                };
                let step = self.eap.respond(&response);
                self.step(identifier, step)
            }
            State::Succeeding(binding) => self.conclude(&binding, plaintext),
            // Whatever the peer says, the outcome is the same.
            State::Failing(refusal) => Err(refusal),
        }
    }

    pub fn checked(&mut self, identifier: u8, verdict: Verdict) -> Result<Phase2Step, Refusal> {
        let step = self.eap.checked(verdict);
        self.step(identifier, step)
    }

    fn step(
        &mut self,
        identifier: u8,
        step: Result<InnerStep, Refusal>,
    ) -> Result<Phase2Step, Refusal> {
        let next = identifier.wrapping_add(1);
        match step {
            Ok(InnerStep::Request(kind, data)) => {
                Ok(Phase2Step::Send([&[kind], &data[..]].concat()))
            }
            Ok(InnerStep::Check(login)) => Ok(Phase2Step::Check(login)),
            Ok(InnerStep::Success(key)) => {
                let binding = Binding::new(&self.tunnel_key, &key.unwrap_or_default());
                let request = binding.request(&random()?);
                self.state = State::Succeeding(binding);
                Ok(Phase2Step::Send(tlv::request(next, true, Some(&request))))
            }
            Err(refusal) => {
                self.state = State::Failing(refusal);
                Ok(Phase2Step::Send(tlv::request(next, false, None)))
            }
        }
    }

    /// MS-PEAP section 3.3.5.4.7.
    fn conclude(&self, binding: &Binding, plaintext: &[u8]) -> Result<Phase2Step, Refusal> {
        let refuse = |reason, detail: &str| Err(Refusal::new(reason, detail));
        match tlv::parse(plaintext) {
            None => refuse(Reason::InvalidEapPacket, "malformed result from the peer"),
            Some(answer) if !answer.success => {
                refuse(Reason::MethodRefused, "the peer reported a failure")
            }
            Some(answer) => match answer.crypto_binding {
                Some(response) if binding.verify(response) => {
                    Ok(Phase2Step::Success(Some(binding.msk())))
                }
                Some(_) => refuse(Reason::BindingFailed, "wrong cryptobinding"),
                None if self.require_crypto_binding => {
                    refuse(Reason::BindingFailed, "the peer sent no cryptobinding")
                }
                None => Ok(Phase2Step::Success(None)),
            },
        }
    }
}
