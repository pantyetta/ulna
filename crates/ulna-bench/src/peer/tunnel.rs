//! What a peer says inside its TLS tunnel.

use super::{ms_chap::nt_response, response};
use crate::Result;

#[derive(Clone, Copy)]
pub enum Tunnel {
    TtlsPap,
    /// With MS-CHAP-V2.
    Peap,
}

const TYPE_MS_CHAP_V2: u8 = 26;
const TYPE_TLV: u8 = 33;
const RESULT_SUCCESS: [u8; 6] = [0x80, 3, 0, 2, 0, 1];

impl Tunnel {
    pub const fn eap_type(self) -> u8 {
        match self {
            Self::TtlsPap => 21,
            Self::Peap => 25,
        }
    }

    /// Answers what came through the tunnel: nothing once it is open.
    pub fn answer(self, user: &str, password: &str, received: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::TtlsPap => Ok([avp(1, user.as_bytes()), avp(2, password.as_bytes())].concat()),
            Self::Peap => peap(user, password, received),
        }
    }
}

/// RFC 5281 section 10.1, with the M bit.
fn avp(code: u32, data: &[u8]) -> Vec<u8> {
    let flags_and_length = 0x4000_0000 | (8 + data.len()) as u32;
    let mut avp = [&code.to_be_bytes(), &flags_and_length.to_be_bytes(), data].concat();
    avp.resize(avp.len().next_multiple_of(4), 0);
    avp
}

/// EAP without its header, except for the result at the end.
fn peap(user: &str, password: &str, received: &[u8]) -> Result<Vec<u8>> {
    match received {
        [] => Ok(vec![]),
        [1] => Ok([&[1], user.as_bytes()].concat()),
        // Challenge: OpCode, ID, MS-Length, Value-Size, then 16 octets.
        [TYPE_MS_CHAP_V2, 1, id, _, _, 16, rest @ ..] => {
            let server = rest.get(..16).ok_or("the challenge is cut off")?;
            let mut own = [0; 16];
            getrandom::fill(&mut own)?;
            let answer = nt_response(user, password, server, &own)?;
            let [high, low] = ((5 + 49 + user.len()) as u16).to_be_bytes();
            let head = [TYPE_MS_CHAP_V2, 2, *id, high, low, 49];
            Ok([&head, &own[..], &[0; 8], &answer, &[0], user.as_bytes()].concat())
        }
        [TYPE_MS_CHAP_V2, 3, ..] => Ok(vec![TYPE_MS_CHAP_V2, 3]),
        // Without cryptobinding, like old devices.
        [1, id, _, _, TYPE_TLV, tlvs @ ..] if tlvs.starts_with(&RESULT_SUCCESS) => {
            Ok(response(*id, TYPE_TLV, &RESULT_SUCCESS))
        }
        _ => Err("the server refused, or said something unexpected".into()),
    }
}
