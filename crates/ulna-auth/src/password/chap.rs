//! Checking a CHAP response (RFC 2865 section 2.2).

use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

pub(crate) fn matches(
    password: &[u8],
    identifier: u8,
    challenge: &[u8],
    response: &[u8; 16],
) -> bool {
    let expected = Md5::new()
        .chain_update([identifier])
        .chain_update(password)
        .chain_update(challenge)
        .finalize();
    expected.as_slice().ct_eq(response).into()
}
