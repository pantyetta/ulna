//! EAP inside a tunnel: the Identity, then one method. How the packets travel
//! is up to the tunnel (design 0008).

mod md5_challenge;
mod mschapv2;

use ulna_auth::{Login, Reason, Verdict};
use zeroize::Zeroizing;

use self::{md5_challenge::Md5Challenge, mschapv2::MsChapV2};
use crate::packet::{Response, TYPE_IDENTITY, TYPE_MD5_CHALLENGE, TYPE_MSCHAPV2, TYPE_NAK};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InnerType {
    Md5Challenge,
    MsChapV2,
}

impl InnerType {
    fn eap_type(self) -> u8 {
        match self {
            Self::Md5Challenge => TYPE_MD5_CHALLENGE,
            Self::MsChapV2 => TYPE_MSCHAPV2,
        }
    }
}

/// Why the authentication failed, and more for the log.
pub(crate) struct Refusal(pub Reason, pub String);

impl Refusal {
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self(reason, detail.into())
    }
}

pub(crate) enum InnerStep {
    /// The Type and the Type-Data of the next request.
    Request(u8, Vec<u8>),
    /// Check this, then call [`InnerEap::checked`].
    Check(Login),
    /// With the keys of the method, if it has any.
    Success(Option<Zeroizing<[u8; 32]>>),
}

pub(crate) struct InnerEap {
    /// Methods not offered yet, in the order of preference.
    offers: Vec<InnerType>,
    user: Vec<u8>,
    phase: Phase,
}

enum Phase {
    Identity,
    Method {
        method: Method,
        /// The peer has accepted the method by answering it.
        begun: bool,
    },
}

enum Method {
    Md5Challenge(Md5Challenge),
    MsChapV2(MsChapV2),
}

impl InnerEap {
    /// Expects a response to a request for the Identity first.
    pub fn new(offers: &[InnerType]) -> Self {
        Self {
            offers: offers.to_vec(),
            user: Vec::new(),
            phase: Phase::Identity,
        }
    }

    /// Who the peer claims to be. Empty until it has said so.
    pub fn user(&self) -> &[u8] {
        &self.user
    }

    /// The method on offer or in progress.
    pub fn method(&self) -> Option<InnerType> {
        match &self.phase {
            Phase::Identity => None,
            Phase::Method { method, .. } => Some(match method {
                Method::Md5Challenge(_) => InnerType::Md5Challenge,
                Method::MsChapV2(_) => InnerType::MsChapV2,
            }),
        }
    }

    /// Why the method is about to fail, once the peer has been told.
    pub fn failing(&self) -> Option<Reason> {
        match &self.phase {
            Phase::Method {
                method: Method::MsChapV2(m),
                ..
            } => m.failing(),
            _ => None,
        }
    }

    pub fn respond(&mut self, response: &Response<'_>) -> Result<InnerStep, Refusal> {
        // The next request has the next identifier.
        let next = response.identifier.wrapping_add(1);
        let expected = self.method().map(InnerType::eap_type);
        match &mut self.phase {
            Phase::Identity if response.kind == TYPE_IDENTITY => {
                self.user = response.data.to_vec();
                self.offer(next, |_| true)
            }
            // RFC 3748 section 2.1: no change of method once it has begun.
            Phase::Method { begun: false, .. } if response.kind == TYPE_NAK => {
                let wanted = response.data;
                self.offer(next, |eap_type| wanted.contains(&eap_type))
                    .map_err(|Refusal(reason, detail)| {
                        Refusal(reason, format!("{detail}; the peer asked for {wanted:?}"))
                    })
            }
            Phase::Method { method, begun } if Some(response.kind) == expected => {
                *begun = true;
                match method {
                    Method::Md5Challenge(m) => m.respond(&self.user, response),
                    Method::MsChapV2(m) => m.respond(&self.user, response.data),
                }
            }
            _ => Err(Refusal::new(
                Reason::InvalidEapPacket,
                "unexpected inner EAP packet",
            )),
        }
    }

    /// Takes the answer to [`InnerStep::Check`].
    pub fn checked(&mut self, verdict: Verdict) -> Result<InnerStep, Refusal> {
        match (&mut self.phase, verdict) {
            (
                Phase::Method {
                    method: Method::MsChapV2(m),
                    ..
                },
                verdict,
            ) => m.checked(verdict),
            (_, Verdict::Right(_)) => Ok(InnerStep::Success(None)),
            (_, Verdict::Wrong(reason)) => Err(Refusal::new(reason, "")),
        }
    }

    fn offer(
        &mut self,
        identifier: u8,
        acceptable: impl Fn(u8) -> bool,
    ) -> Result<InnerStep, Refusal> {
        let next = (self.offers.iter()).position(|offer| acceptable(offer.eap_type()));
        let Some(next) = next else {
            return Err(Refusal::new(
                Reason::MethodRefused,
                "no inner EAP method in common",
            ));
        };
        let offer = self.offers.remove(next);
        let challenge = random()?;
        let (method, data) = match offer {
            InnerType::Md5Challenge => {
                let (method, data) = Md5Challenge::start(challenge);
                (Method::Md5Challenge(method), data)
            }
            InnerType::MsChapV2 => {
                let (method, data) = MsChapV2::start(identifier, challenge);
                (Method::MsChapV2(method), data)
            }
        };
        self.phase = Phase::Method {
            method,
            begun: false,
        };
        Ok(InnerStep::Request(offer.eap_type(), data))
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Refusal> {
    let mut octets = [0; N];
    match getrandom::fill(&mut octets) {
        Ok(()) => Ok(octets),
        Err(e) => Err(Refusal::new(
            Reason::TlsFailed,
            format!("no random numbers: {e}"),
        )),
    }
}
