//! EAP MD5-Challenge (RFC 3748 section 5.4).

use ulna_auth::{Login, Proof, Reason};

use super::{InnerStep, Refusal};
use crate::packet::Response;

pub(super) struct Md5Challenge {
    challenge: [u8; 16],
}

impl Md5Challenge {
    pub fn start(challenge: [u8; 16]) -> (Self, Vec<u8>) {
        let data = [&[16], &challenge[..]].concat();
        (Self { challenge }, data)
    }

    pub fn respond(&self, user: &[u8], response: &Response<'_>) -> Result<InnerStep, Refusal> {
        // Value-Size, the value, then an optional name.
        let answer = (response.data.split_first())
            .filter(|(size, _)| **size == 16)
            .and_then(|(_, rest)| rest.first_chunk::<16>());
        let Some(answer) = answer else {
            return Err(Refusal::new(
                Reason::MalformedCredentials,
                "malformed MD5 response",
            ));
        };
        let proof = Proof::Challenge {
            identifier: response.identifier,
            challenge: self.challenge.to_vec(),
            response: *answer,
        };
        Login::new(user, proof)
            .map(InnerStep::Check)
            .map_err(|reason| Refusal::new(reason, "unusable inner identity"))
    }
}
