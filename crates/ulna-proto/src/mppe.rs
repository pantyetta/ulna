//! Microsoft key attributes, for MPPE and for the EAP MSK (RFC 2548 section
//! 2.4).

use zeroize::Zeroizing;

use crate::{Authenticator, MICROSOFT, crypto::md5, vendor_value};

const MS_MPPE_SEND_KEY: u8 = 16;
const MS_MPPE_RECV_KEY: u8 = 17;

/// Values of the two Vendor-Specific attributes for an Access-Accept, named
/// from the side of the client. Keys have up to 32 octets.
///
/// `salt` must be random; the attributes get different salts derived from it.
#[must_use]
pub fn encrypt_mppe_keys(
    receive: &[u8],
    send: &[u8],
    secret: &[u8],
    request_authenticator: &Authenticator,
    salt: [u8; 2],
) -> [Vec<u8>; 2] {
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
    debug_assert!(key.len() <= 32);
    // Key-Length, the key and padding. Allocated at once, so that growing
    // leaves no copy of the key behind.
    let len = (1 + key.len()).next_multiple_of(16);
    let mut plain = Zeroizing::new(Vec::with_capacity(len));
    plain.push(key.len() as u8);
    plain.extend(key);
    plain.resize(len, 0);
    let mut data = salt.to_vec();
    let mut mask = Zeroizing::new(md5(&[secret, request_authenticator, &salt]));
    for block in plain.as_chunks::<16>().0 {
        let mut cipher = [0; 16];
        for ((c, p), m) in cipher.iter_mut().zip(block).zip(mask.iter()) {
            *c = p ^ m;
        }
        data.extend(cipher);
        *mask = md5(&[secret, &cipher]);
    }
    vendor_value(MICROSOFT, kind, &data)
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
        let keys: [u8; 64] = std::array::from_fn(|i| i as u8);
        // The length of an MSK half, and of a key for MPPE.
        for (key_len, vendor_len) in [(32, 52), (16, 36)] {
            let (receive, send) = (&keys[..key_len], &keys[key_len..2 * key_len]);
            let [r, s] = encrypt_mppe_keys(receive, send, b"secret", &[7; 16], [0, 0]);
            assert_eq!(r[..6], [0, 0, 1, 55, 17, vendor_len]);
            assert_eq!(s[..6], [0, 0, 1, 55, 16, vendor_len]);
            assert_eq!(r.len(), 4 + usize::from(vendor_len));
            assert_eq!(decrypt(&r, b"secret", &[7; 16]), receive);
            assert_eq!(decrypt(&s, b"secret", &[7; 16]), send);
            assert!(r[6] & 0x80 != 0 && s[6] & 0x80 != 0);
            assert_ne!(r[6..8], s[6..8], "salts must be unique");
        }
    }
}
