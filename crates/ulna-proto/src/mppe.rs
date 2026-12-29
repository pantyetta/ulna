//! Microsoft key attributes that carry the EAP MSK (RFC 2548 section 2.4).

use zeroize::Zeroizing;

use crate::{Authenticator, crypto::md5};

const MICROSOFT: u32 = 311;
const MS_MPPE_SEND_KEY: u8 = 16;
const MS_MPPE_RECV_KEY: u8 = 17;
/// Key-Length, a 32-octet key and padding.
const PLAIN_LEN: usize = 48;

/// Values of the two Vendor-Specific attributes for an Access-Accept: the
/// first half of the MSK is the receive key, the second half the send key.
///
/// `salt` must be random; the attributes get different salts derived from it.
#[must_use]
pub fn encrypt_msk(
    msk: &[u8; 64],
    secret: &[u8],
    request_authenticator: &Authenticator,
    salt: [u8; 2],
) -> [Vec<u8>; 2] {
    let (receive, send) = msk.split_at(32);
    let [high, low] = salt;
    // The leftmost bit must be set, and the salts must differ.
    let first = [high | 0x80, low];
    let second = [high | 0x80, low ^ 1];
    [
        attribute(
            MS_MPPE_RECV_KEY,
            receive,
            secret,
            request_authenticator,
            first,
        ),
        attribute(
            MS_MPPE_SEND_KEY,
            send,
            secret,
            request_authenticator,
            second,
        ),
    ]
}

fn attribute(
    kind: u8,
    key: &[u8],
    secret: &[u8],
    request_authenticator: &Authenticator,
    salt: [u8; 2],
) -> Vec<u8> {
    let mut plain = Zeroizing::new([0; PLAIN_LEN]);
    let source = std::iter::once(key.len() as u8).chain(key.iter().copied());
    for (to, from) in plain.iter_mut().zip(source) {
        *to = from;
    }
    let mut value = MICROSOFT.to_be_bytes().to_vec();
    value.extend([kind, (4 + PLAIN_LEN) as u8]);
    value.extend(salt);
    let mut mask = Zeroizing::new(md5(&[secret, request_authenticator, &salt]));
    for block in plain.as_chunks::<16>().0 {
        let mut cipher = [0; 16];
        for ((c, p), m) in cipher.iter_mut().zip(block).zip(mask.iter()) {
            *c = p ^ m;
        }
        value.extend(cipher);
        *mask = md5(&[secret, &cipher]);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The receiving side, written from the RFC text.
    fn decrypt(value: &[u8], secret: &[u8], authenticator: &Authenticator) -> Vec<u8> {
        let (salt, cipher) = value[6..].split_at(2);
        let mut previous = [&authenticator[..], salt].concat();
        let mut plain = Vec::new();
        for block in cipher.chunks(16) {
            let mask = md5(&[secret, &previous]);
            plain.extend(block.iter().zip(mask).map(|(c, m)| c ^ m));
            previous = block.to_vec();
        }
        let len = usize::from(plain[0]);
        plain[1..=len].to_vec()
    }

    #[test]
    fn keys_can_be_recovered() {
        let msk: [u8; 64] = std::array::from_fn(|i| i as u8);
        let [recv, send] = encrypt_msk(&msk, b"secret", &[7; 16], [0, 0]);
        assert_eq!(recv[..6], [0, 0, 1, 55, 17, 52]);
        assert_eq!(send[..6], [0, 0, 1, 55, 16, 52]);
        assert_eq!(decrypt(&recv, b"secret", &[7; 16]), msk[..32]);
        assert_eq!(decrypt(&send, b"secret", &[7; 16]), msk[32..]);
        assert!(recv[6] & 0x80 != 0 && send[6] & 0x80 != 0);
        assert_ne!(recv[6..8], send[6..8], "salts must be unique");
    }
}
