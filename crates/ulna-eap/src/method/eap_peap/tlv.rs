//! The EAP TLV Extensions Method (MS-PEAP section 2.2.8.1), by which both
//! sides tell each other the result.

use crate::packet::{self, Response, TYPE_TLV_EXTENSIONS};

const MANDATORY: u16 = 0x8000;
const TYPE_MASK: u16 = 0x3fff;
const RESULT: u16 = 3;
const CRYPTO_BINDING: u16 = 12;

const SUCCESS: u16 = 1;
const FAILURE: u16 = 2;

/// Type, Length and the value of a cryptobinding TLV.
pub(super) const CRYPTO_BINDING_LEN: usize = 60;
pub(super) const CRYPTO_BINDING_HEADER: [u8; 4] = [0, CRYPTO_BINDING as u8, 0, 56];

/// A whole EAP packet: this method keeps the header that others leave out.
pub(super) fn request(
    identifier: u8,
    success: bool,
    crypto_binding: Option<&[u8; CRYPTO_BINDING_LEN]>,
) -> Vec<u8> {
    let status = if success { SUCCESS } else { FAILURE };
    let mut data = Vec::new();
    for field in [MANDATORY | RESULT, 2, status] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    if let Some(tlv) = crypto_binding {
        data.extend_from_slice(tlv);
    }
    packet::request(identifier, TYPE_TLV_EXTENSIONS, &data)
}

pub(super) struct Answer<'a> {
    pub success: bool,
    /// The whole TLV.
    pub crypto_binding: Option<&'a [u8; CRYPTO_BINDING_LEN]>,
}

/// `None` without a well-formed Result TLV. Mandatory TLVs that are not known
/// make the packet useless, too.
pub(super) fn parse(plaintext: &[u8]) -> Option<Answer<'_>> {
    let response = Response::parse(plaintext).filter(|r| r.kind == TYPE_TLV_EXTENSIONS)?;
    let mut rest = response.data;
    let mut success = None;
    let mut crypto_binding = None;
    while !rest.is_empty() {
        let (&[t0, t1, l0, l1], _) = rest.split_first_chunk::<4>()?;
        let kind = u16::from_be_bytes([t0, t1]);
        let end = 4 + usize::from(u16::from_be_bytes([l0, l1]));
        let (tlv, tail) = rest.split_at_checked(end)?;
        match kind & TYPE_MASK {
            RESULT if success.is_none() => {
                success = Some(match tlv {
                    [_, _, _, _, 0, 1] => true,
                    [_, _, _, _, 0, 2] => false,
                    _ => return None,
                });
            }
            CRYPTO_BINDING if crypto_binding.is_none() => {
                crypto_binding = Some(tlv.try_into().ok()?);
            }
            RESULT | CRYPTO_BINDING => return None,
            _ if kind & MANDATORY != 0 => return None,
            _ => {}
        }
        rest = tail;
    }
    Some(Answer {
        success: success?,
        crypto_binding,
    })
}
