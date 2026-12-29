//! MS-CHAP-V2 (RFC 2759) and the keys that come with it (RFC 3079).

use des::{
    Des,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use md4::Md4;
use secrecy::ExposeSecret;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::nt_hash::nt_password_hash;
use crate::{
    Credential, CredentialStore, MsChapV2Response, MsChapV2Success, Reason, StoreError, Verdict,
};

pub(super) async fn check<S: CredentialStore>(
    store: &S,
    user: &[u8],
    response: &MsChapV2Response,
) -> Result<Verdict, StoreError> {
    let hash = match store.lookup(user).await? {
        None => return Ok(Verdict::Wrong(Reason::UnknownUser)),
        Some(Credential::NtHash(hash)) => Some((*hash).clone()),
        Some(Credential::Cleartext(password)) => nt_password_hash(password.expose_secret()),
        Some(Credential::PasswordHash(_)) => None,
    };
    Ok(match hash {
        None => Verdict::Wrong(Reason::IncompatiblePassword),
        Some(hash) => verify(&hash, response),
    })
}

fn verify(password_hash: &[u8; 16], response: &MsChapV2Response) -> Verdict {
    let challenge = challenge_hash(response);
    let expected = challenge_response(&challenge, password_hash);
    if !bool::from(expected.ct_eq(&response.nt_response)) {
        return Verdict::Wrong(Reason::WrongPassword);
    }
    let hash_hash = Zeroizing::new(<[u8; 16]>::from(Md4::digest(password_hash)));
    Verdict::Right(Some(MsChapV2Success {
        authenticator_response: authenticator_response(
            &hash_hash,
            &response.nt_response,
            &challenge,
        ),
        session_key: session_key(&hash_hash, &response.nt_response),
    }))
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The first `N` octets.
fn truncated<const N: usize>(digest: [u8; 20]) -> [u8; N] {
    let mut short = [0; N];
    for (to, from) in short.iter_mut().zip(digest) {
        *to = from;
    }
    short
}

/// RFC 2759 section 8.2. The user name counts without its domain.
fn challenge_hash(response: &MsChapV2Response) -> [u8; 8] {
    let name = response.name.rsplit(|b| *b == b'\\').next();
    truncated(sha1(&[
        &response.peer_challenge,
        &response.authenticator_challenge,
        name.unwrap_or_default(),
    ]))
}

/// RFC 2759 section 8.5: three DES keys from the padded hash.
fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut keys = Zeroizing::new([0; 21]);
    for (to, from) in keys.iter_mut().zip(password_hash) {
        *to = *from;
    }
    let mut response = [0; 24];
    let blocks = response.as_chunks_mut::<8>().0;
    for (block, key) in blocks.iter_mut().zip(keys.as_chunks::<7>().0) {
        let mut encrypted = (*challenge).into();
        Des::new(&(*des_key(key)).into()).encrypt_block(&mut encrypted);
        *block = encrypted.into();
    }
    response
}

/// Spreads 56 bits over 8 octets, whose lowest bits are a parity that DES
/// ignores.
fn des_key(key: &[u8; 7]) -> Zeroizing<[u8; 8]> {
    let bits = key.iter().fold(0_u64, |bits, b| bits << 8 | u64::from(*b));
    let mut spread = Zeroizing::new([0; 8]);
    for (i, octet) in spread.iter_mut().enumerate() {
        *octet = (bits >> (49 - 7 * i) << 1) as u8;
    }
    spread
}

/// RFC 2759 section 8.7.
fn authenticator_response(
    hash_hash: &[u8; 16],
    nt_response: &[u8; 24],
    challenge: &[u8; 8],
) -> String {
    const MAGIC1: &[u8; 39] = b"Magic server to client signing constant";
    const MAGIC2: &[u8; 41] = b"Pad to make it do more than one iteration";
    let digest = sha1(&[hash_hash, nt_response, MAGIC1]);
    let digest = sha1(&[&digest, challenge, MAGIC2]);
    let hex: String = digest.iter().map(|octet| format!("{octet:02X}")).collect();
    format!("S={hex}")
}

/// RFC 3079 section 3.4, with keys of 128 bits.
fn session_key(hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> Zeroizing<[u8; 32]> {
    const MASTER: &[u8; 27] = b"This is the MPPE Master Key";
    const RECEIVE: &[u8; 84] = b"On the client side, this is the send key; \
        on the server side, it is the receive key.";
    const SEND: &[u8; 84] = b"On the client side, this is the receive key; \
        on the server side, it is the send key.";
    let master = Zeroizing::new(truncated::<16>(sha1(&[hash_hash, nt_response, MASTER])));
    let half = |magic: &[u8]| truncated::<16>(sha1(&[&*master, &[0; 40], magic, &[0xf2; 40]]));
    let mut key = Zeroizing::new([0; 32]);
    let halves = half(RECEIVE).into_iter().chain(half(SEND));
    for (to, from) in key.iter_mut().zip(halves) {
        *to = from;
    }
    key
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

    fn example(name: &[u8]) -> MsChapV2Response {
        MsChapV2Response {
            name: name.to_vec(),
            authenticator_challenge: hex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28"),
            peer_challenge: hex("21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E"),
            nt_response: hex(
                "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF",
            ),
        }
    }

    /// RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
    #[test]
    fn rfc_examples() {
        let hash = nt_password_hash(b"clientPass").unwrap();
        assert_eq!(
            *hash,
            hex("44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE")
        );
        assert_eq!(
            challenge_hash(&example(b"User")),
            hex("D0 2E 43 86 BC E9 12 26")
        );
        for name in [&b"User"[..], b"DOMAIN\\User"] {
            let Verdict::Right(Some(success)) = verify(&hash, &example(name)) else {
                panic!("refused")
            };
            assert_eq!(
                success.authenticator_response,
                "S=407A5589115FD0D6209F510FE9C04566932CDA56"
            );
            let send = hex::<16>("8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB");
            assert_eq!(success.session_key[16..], send);
        }
    }

    #[test]
    fn refuses_another_password_name_or_challenge() {
        let hash = nt_password_hash(b"clientPass").unwrap();
        let mut replayed = example(b"User");
        replayed.authenticator_challenge = [0; 16];
        for (hash, response) in [
            (nt_password_hash(b"clientpass").unwrap(), example(b"User")),
            (hash.clone(), example(b"user")),
            (hash, replayed),
        ] {
            assert_eq!(verify(&hash, &response).reason(), Reason::WrongPassword);
        }
    }
}
