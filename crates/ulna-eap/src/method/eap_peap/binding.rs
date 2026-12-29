//! Cryptobinding (MS-PEAP section 3.1.5.5): both sides show that they hold the
//! keys of the tunnel and of the authentication inside it.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::tlv::{CRYPTO_BINDING_HEADER, CRYPTO_BINDING_LEN};
use crate::packet::TYPE_PEAP;

const SUBTYPE_REQUEST: u8 = 0;
const SUBTYPE_RESPONSE: u8 = 1;
/// Reserved, Version, RecvVersion and SubType follow the header.
const FIXED_LEN: usize = 8;
const MAC_OFFSET: usize = CRYPTO_BINDING_LEN - 20;

pub(super) struct Binding {
    /// IPMK.
    intermediate_key: Zeroizing<[u8; 40]>,
    /// CMK.
    mac_key: Zeroizing<[u8; 20]>,
}

impl Binding {
    /// `tunnel_key` is the start of the key material of the tunnel;
    /// `inner_key` is the ISK.
    pub fn new(tunnel_key: &[u8; 40], inner_key: &[u8; 32]) -> Self {
        let keys = Zeroizing::new(prf_plus::<60>(
            tunnel_key,
            &[b"Inner Methods Compound Keys", inner_key],
        ));
        let mut binding = Self {
            intermediate_key: Zeroizing::new([0; 40]),
            mac_key: Zeroizing::new([0; 20]),
        };
        let places = (binding.intermediate_key.iter_mut()).chain(binding.mac_key.iter_mut());
        for (to, from) in places.zip(keys.iter()) {
            *to = *from;
        }
        binding
    }

    pub fn request(&self, nonce: &[u8; 32]) -> [u8; CRYPTO_BINDING_LEN] {
        self.tlv(SUBTYPE_REQUEST, nonce)
    }

    pub fn verify(&self, response: &[u8; CRYPTO_BINDING_LEN]) -> bool {
        let nonce = response.get(FIXED_LEN..MAC_OFFSET);
        let Some(nonce) = nonce.and_then(|n| <&[u8; 32]>::try_from(n).ok()) else {
            return false;
        };
        self.tlv(SUBTYPE_RESPONSE, nonce).ct_eq(response).into()
    }

    fn tlv(&self, subtype: u8, nonce: &[u8; 32]) -> [u8; CRYPTO_BINDING_LEN] {
        let mut tlv = [0; CRYPTO_BINDING_LEN];
        let head = CRYPTO_BINDING_HEADER.into_iter().chain([0, 0, 0, subtype]);
        for (to, from) in tlv.iter_mut().zip(head.chain(*nonce)) {
            *to = from;
        }
        let mac = hmac_sha1(&*self.mac_key, &[&tlv, &[TYPE_PEAP]]);
        for (to, from) in tlv.iter_mut().skip(MAC_OFFSET).zip(mac) {
            *to = from;
        }
        tlv
    }

    /// The first half of the CSK, which takes the place of the tunnel's MSK.
    pub fn msk(&self) -> Zeroizing<[u8; 64]> {
        let label = b"Session Key Generating Function\0";
        Zeroizing::new(prf_plus(&*self.intermediate_key, &[label]))
    }
}

/// PRF+ as MS-PEAP section 3.1.5.5.2.2 defines it, for less than 256 octets.
fn prf_plus<const N: usize>(key: &[u8], seed: &[&[u8]]) -> [u8; N] {
    let mut output = [0; N];
    let mut previous: Zeroizing<Vec<u8>> = Zeroizing::default();
    for (n, block) in (1_u8..).zip(output.chunks_mut(20)) {
        let seed = seed.concat();
        previous = Zeroizing::new(hmac_sha1(key, &[&previous, &seed, &[n, 0, 0]]).to_vec());
        for (to, from) in block.iter_mut().zip(previous.iter()) {
            *to = *from;
        }
    }
    output
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    // HMAC takes keys of any length, so this cannot fail.
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(key) else {
        return [0; 20];
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let octets: Vec<u8> = text
            .split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect();
        octets.try_into().unwrap()
    }

    /// MS-PEAP sections 4.4.1 and 4.4.3.
    #[test]
    fn ms_peap_example() {
        let binding = Binding::new(
            &hex("73 8B B5 F4 62 D5 8E 7E D8 44 E1 F0 0D 0E BE 50 C5 0A 20 50
                DE 11 99 77 10 D6 5F 45 FB 5F BA B7 E3 18 1E 92 4F 42 97 38"),
            &hex("67 3E 96 14 01 BE FB A5 60 71 7B 3B 5D DD 40 38
                65 67 F9 F4 16 FD 3E 9D FC 71 16 3B DF F2 FA 95"),
        );
        let nonce = hex("BD A7 A5 99 FA 81 65 21 AD 30 64 C2 BD DB D1 6E
            AA 94 9E 7D 98 A8 D7 94 31 47 CF 42 5D 85 DA 7B");
        let expected = hex("00 0C 00 38 00 00 00 00 BD A7 A5 99 FA 81 65 21
            AD 30 64 C2 BD DB D1 6E AA 94 9E 7D 98 A8 D7 94
            31 47 CF 42 5D 85 DA 7B 0C BF 10 5E 91 75 57 48
            22 4F BB 83 00 06 26 91 1C FB 1B 0F");
        assert_eq!(binding.request(&nonce), expected);
        // A request must not pass for a response.
        assert!(!binding.verify(&expected));
        assert!(binding.verify(&binding.tlv(SUBTYPE_RESPONSE, &nonce)));
        let msk = hex("6A 02 D7 82 20 1B C7 13 8B F8 EF F7 33 B4 96 97
            0D 7C AB 30 0A C9 57 72 78 E1 DD D5 AE F7 66 97
            17 52 D4 E5 84 A1 C8 95 03 9B 4D 05 E3 BC 9A 84
            84 DD C2 AA 6E 2C E1 62 76 5C 40 68 BF F6 5A 45");
        assert_eq!(*binding.msk(), msk);
    }
}
