//! MD5-Challenge without a tunnel (design 0009). Does not prove the server to
//! the peer and makes no keys.

use ulna_auth::{Method, Reason, Verdict};

use super::{EapMethod, MethodStep};
use crate::{
    md5_challenge::Md5Challenge, packet::Response, random::random, refusal::Refusal, stage::Stage,
    tls::fragments::Invalid,
};

pub(super) struct EapMd5 {
    challenge: Md5Challenge,
    identity: Vec<u8>,
}

impl EapMd5 {
    /// Also returns the Type-Data of the first request.
    pub fn start(identity: &[u8]) -> Result<(Self, Vec<u8>), Refusal> {
        let (challenge, data) = Md5Challenge::start(random()?);
        let method = Self {
            challenge,
            identity: identity.to_vec(),
        };
        Ok((method, data))
    }

    fn identity(&self) -> Option<String> {
        Some(ulna_auth::readable(&self.identity))
    }
}

impl EapMethod for EapMd5 {
    fn label(&self) -> Method {
        Method::EapMd5
    }

    fn stage(&self) -> Stage {
        Stage::Login
    }

    fn failing(&self) -> Option<Reason> {
        None
    }

    fn handle(&mut self, response: &Response<'_>) -> Result<MethodStep, Invalid> {
        Ok(match self.challenge.respond(&self.identity, response) {
            Ok(login) => MethodStep::Authenticate(login),
            Err(refusal) => MethodStep::refusal(refusal, self.identity()),
        })
    }

    fn authenticated(&mut self, verdict: Verdict) -> MethodStep {
        match verdict {
            Verdict::Right(_) => MethodStep::Success {
                msk: None,
                identity: self.identity(),
            },
            Verdict::Wrong(reason) => {
                MethodStep::refusal(Refusal::new(reason, ""), self.identity())
            }
        }
    }
}
