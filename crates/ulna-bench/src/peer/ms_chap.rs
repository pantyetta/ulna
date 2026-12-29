//! The response of MS-CHAP-V2 (RFC 2759 section 8.1).

use des::{
    Des,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use md4::{Digest, Md4};
use sha1::Sha1;

use crate::Result;

pub fn nt_response(
    user: &str,
    password: &str,
    server_challenge: &[u8],
    peer_challenge: &[u8],
) -> Result<Vec<u8>> {
    let challenge = Sha1::new()
        .chain_update(peer_challenge)
        .chain_update(server_challenge)
        .chain_update(user)
        .finalize();
    let challenge = challenge.first_chunk::<8>().ok_or("SHA-1 is too short")?;
    let unicode: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut keys = Md4::digest(unicode).to_vec();
    keys.resize(21, 0);
    let mut response = Vec::with_capacity(24);
    for key in keys.as_chunks::<7>().0 {
        let mut block = (*challenge).into();
        Des::new(&spread(*key).into()).encrypt_block(&mut block);
        response.extend_from_slice(&block);
    }
    Ok(response)
}

/// Seven octets as the eight of a DES key, whose lowest bits do not matter.
fn spread(key: [u8; 7]) -> [u8; 8] {
    let bits = key.iter().fold(0_u64, |bits, b| bits << 8 | u64::from(*b));
    std::array::from_fn(|i| ((bits >> (49 - 7 * i)) as u8) << 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 2759 section 9.2.
    #[test]
    fn example_of_the_rfc() {
        let server = *b"\x5B\x5D\x7C\x7D\x7B\x3F\x2F\x3E\x3C\x2C\x60\x21\x32\x26\x26\x28";
        let peer = *b"\x21\x40\x23\x24\x25\x5E\x26\x2A\x28\x29\x5F\x2B\x3A\x33\x7C\x7E";
        let expected = b"\x82\x30\x9E\xCD\x8D\x70\x8B\x5E\xA0\x8F\xAA\x39\x81\xCD\x83\x54\
                         \x42\x33\x11\x4A\x3D\x85\xD6\xDF";
        let response = nt_response("User", "clientPass", &server, &peer).unwrap();
        assert_eq!(response, expected);
    }
}
