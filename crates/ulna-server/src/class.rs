//! The Class attribute (RFC 2865 section 5.25): clients return it with every
//! report about the connection. It carries the name from inside EAP, which they
//! do not know, encrypted with a key that every server with the same shared
//! secret can derive (design 0016 section 5).

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    hmac,
};
use ulna_proto::MAX_VALUE_LEN;

/// Begins every value, and separates its key from other uses of the secret.
const VERSION: &[u8] = b"ulna1";

/// `None` if the name does not fit. Then the client reports the outer name.
pub fn seal(secret: &[u8], user: &str) -> Option<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).ok()?;
    let mut sealed = user.as_bytes().to_vec();
    key(secret)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut sealed,
        )
        .ok()?;
    let value = [VERSION, &nonce, &sealed].concat();
    (value.len() <= MAX_VALUE_LEN).then_some(value)
}

/// Whether a server like this one made it, perhaps with another key.
pub fn is_ours(class: &[u8]) -> bool {
    class.starts_with(VERSION)
}

/// `None` if it is not from [`seal`] with this secret.
pub fn open(secret: &[u8], class: &[u8]) -> Option<String> {
    let (nonce, sealed) = class
        .strip_prefix(VERSION)?
        .split_first_chunk::<NONCE_LEN>()?;
    let mut sealed = sealed.to_vec();
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let user = key(secret)?
        .open_in_place(nonce, Aad::empty(), &mut sealed)
        .ok()?;
    String::from_utf8(user.to_vec()).ok()
}

fn key(secret: &[u8]) -> Option<LessSafeKey> {
    let derived = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), VERSION);
    let key = UnboundKey::new(&AES_256_GCM, derived.as_ref()).ok()?;
    Some(LessSafeKey::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_secret_opens_it() {
        let class = seal(b"s3cret", "alice").unwrap();
        assert!(!class.windows(5).any(|w| w == b"alice"));
        assert_ne!(class, seal(b"s3cret", "alice").unwrap());
        assert_eq!(open(b"s3cret", &class).as_deref(), Some("alice"));
        assert_eq!(open(b"other", &class), None);
        assert!(is_ours(&class) && !is_ours(b"from another server"));
        assert_eq!(open(b"s3cret", b"from another server"), None);
        assert_eq!(open(b"s3cret", VERSION), None);
    }

    #[test]
    fn long_names_are_left_out() {
        assert!(seal(b"s", &"x".repeat(220)).is_some());
        assert_eq!(seal(b"s", &"x".repeat(221)), None);
    }
}
