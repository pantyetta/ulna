//! Shared secrets as the database holds them: encrypted, with a key that the
//! database never sees (design 0014 section 4).

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use secrecy::SecretSlice;
use zeroize::Zeroizing;

const VERSION: &str = "v1:";
const KEY_LEN: usize = 32;

/// The first one encrypts; all of them decrypt.
pub struct Keys(Vec<LessSafeKey>);

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").finish_non_exhaustive()
    }
}

impl Keys {
    /// One key in Base64 on each line.
    pub fn parse(text: &[u8]) -> Result<Self, &'static str> {
        const PROBLEM: &str = "each line must be 32 octets in Base64: `openssl rand -base64 32`";
        let keys = text
            .split(|octet| *octet == b'\n')
            .map(<[u8]>::trim_ascii)
            .filter(|line| !line.is_empty())
            .map(|line| {
                let key = Zeroizing::new(STANDARD.decode(line).map_err(|_| PROBLEM)?);
                if key.len() != KEY_LEN {
                    return Err(PROBLEM);
                }
                let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| PROBLEM)?;
                Ok(LessSafeKey::new(key))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err("there is no key");
        }
        Ok(Self(keys))
    }

    /// The name is authenticated, so the result is of no use to other clients.
    pub fn encrypt(&self, name: &str, secret: &[u8]) -> Result<String, &'static str> {
        const PROBLEM: &str = "cannot encrypt";
        let mut nonce = [0; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| "no random numbers")?;
        let mut sealed = secret.to_vec();
        self.0
            .first()
            .ok_or(PROBLEM)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(name.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| PROBLEM)?;
        let sealed = [&nonce[..], &sealed].concat();
        Ok(format!("{VERSION}{}", STANDARD.encode(sealed)))
    }

    pub fn decrypt(&self, name: &str, text: &str) -> Result<SecretSlice<u8>, &'static str> {
        const PROBLEM: &str = "the secret is not from `ulna encrypt-secret`";
        let sealed = text.strip_prefix(VERSION).ok_or(PROBLEM)?;
        let sealed = STANDARD.decode(sealed).map_err(|_| PROBLEM)?;
        let (nonce, sealed) = sealed.split_first_chunk::<NONCE_LEN>().ok_or(PROBLEM)?;
        self.0
            .iter()
            .find_map(|key| {
                // Decryption destroys what it cannot authenticate.
                let mut buffer = Zeroizing::new(sealed.to_vec());
                let nonce = Nonce::assume_unique_for_key(*nonce);
                let secret = key
                    .open_in_place(nonce, Aad::from(name.as_bytes()), &mut buffer)
                    .ok()?;
                Some(secret.to_vec().into())
            })
            .ok_or("the secret was encrypted with another key or for another name")
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn key(octet: u8) -> String {
        STANDARD.encode([octet; KEY_LEN])
    }

    fn keys(text: &str) -> Keys {
        Keys::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn only_the_same_name_and_key_decrypt() {
        let old = keys(&key(1));
        let text = old.encrypt("a", b"s3cret").unwrap();
        assert_ne!(text, old.encrypt("a", b"s3cret").unwrap());
        assert_eq!(old.decrypt("a", &text).unwrap().expose_secret(), b"s3cret");
        assert!(old.decrypt("b", &text).is_err());
        assert!(keys(&key(2)).decrypt("a", &text).is_err());
        let both = keys(&format!("{}\r\n\n{}\n", key(2), key(1)));
        assert!(both.decrypt("a", &text).is_ok());
        let new = both.encrypt("a", b"s3cret").unwrap();
        assert!(old.decrypt("a", &new).is_err());

        let mut sealed = STANDARD.decode(&text[VERSION.len()..]).unwrap();
        sealed[NONCE_LEN] ^= 1;
        let changed = format!("{VERSION}{}", STANDARD.encode(sealed));
        for bad in [changed.as_str(), "", "s3cret", "v1:", "v1:AAAA", "v1:?"] {
            assert!(old.decrypt("a", bad).is_err(), "{bad}");
        }
    }

    /// Made with another implementation (Python's cryptography), as other
    /// programs will: key 0x01 * 32, nonce 0x02 * 12.
    #[test]
    fn the_format_is_the_documented_one() {
        let text = "v1:AgICAgICAgICAgICN+f7en5i98rr9d2qP8On1O8XRV9V8ybeJ/M7mQnm2yE=";
        let secret = keys(&key(1)).decrypt("switch-1", text).unwrap();
        assert_eq!(secret.expose_secret(), b"0123456789abcdef");
    }

    #[test]
    fn keys_must_have_the_right_length() {
        for bad in ["", "\n", "AAAA", "not base64"] {
            assert!(Keys::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
