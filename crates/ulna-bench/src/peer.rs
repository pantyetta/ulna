//! The device that logs in. Written apart from the server's own code, and
//! only for servers that behave: whatever is unexpected ends the login.

mod md5;
mod ms_chap;
mod tls;
mod tunnel;

pub use md5::Md5Peer;
pub use tls::TlsPeer;
pub use tunnel::Tunnel;

use crate::Result;

const TYPE_IDENTITY: u8 = 1;

pub trait Peer: Send {
    /// The first EAP packet.
    fn identity(&self) -> Vec<u8>;
    /// Answers an EAP-Request.
    fn answer(&mut self, request: &[u8]) -> Result<Vec<u8>>;
}

/// The identifier, the type and the data of an EAP-Request.
fn parse(request: &[u8]) -> Result<(u8, u8, &[u8])> {
    match request {
        [1, identifier, _, _, kind, data @ ..] => Ok((*identifier, *kind, data)),
        _ => Err("expected an EAP-Request".into()),
    }
}

fn response(identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let [high, low] = ((5 + data.len()) as u16).to_be_bytes();
    [&[2, identifier, high, low, kind], data].concat()
}
