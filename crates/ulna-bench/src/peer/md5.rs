//! EAP-MD5 (RFC 3748 section 5.4).

use md5::{Digest, Md5};

use super::{Peer, TYPE_IDENTITY, parse, response};
use crate::Result;

const TYPE: u8 = 4;

pub struct Md5Peer {
    user: String,
    password: &'static str,
}

impl Md5Peer {
    pub fn new(user: String, password: &'static str) -> Self {
        Self { user, password }
    }
}

impl Peer for Md5Peer {
    fn identity(&self) -> Vec<u8> {
        response(0, TYPE_IDENTITY, self.user.as_bytes())
    }

    fn answer(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let (identifier, TYPE, [length, rest @ ..]) = parse(request)? else {
            return Err("expected an MD5-Challenge".into());
        };
        let challenge = rest.get(..usize::from(*length)).ok_or("cut off")?;
        let digest = Md5::new()
            .chain_update([identifier])
            .chain_update(self.password)
            .chain_update(challenge)
            .finalize();
        Ok(response(identifier, TYPE, &[&[16], &digest[..]].concat()))
    }
}
