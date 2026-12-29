//! User-Password hiding (RFC 2865 section 5.2).

use zeroize::Zeroizing;

use crate::{Authenticator, crypto::md5};

const BLOCK: usize = 16;
const MAX_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("User-Password must be 16 to 128 octets, in multiples of 16")]
    InvalidLength,
    #[error("password is longer than 128 octets")]
    TooLong,
}

/// Recovers the password, without its padding.
///
/// A wrong shared secret is not detected: the result is then random octets.
pub fn decrypt_user_password(
    hidden: &[u8],
    secret: &[u8],
    request_authenticator: &Authenticator,
) -> Result<Zeroizing<Vec<u8>>, PasswordError> {
    if hidden.is_empty() || hidden.len() > MAX_LEN || !hidden.len().is_multiple_of(BLOCK) {
        return Err(PasswordError::InvalidLength);
    }
    let mut password = Zeroizing::new(Vec::with_capacity(hidden.len()));
    let mut previous: &[u8] = request_authenticator;
    for block in hidden.as_chunks::<BLOCK>().0 {
        let mask = Zeroizing::new(md5(&[secret, previous]));
        password.extend(block.iter().zip(mask.iter()).map(|(c, m)| c ^ m));
        previous = block;
    }
    let len = password.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    password.truncate(len);
    Ok(password)
}

/// The client side of [`decrypt_user_password`].
pub fn encrypt_user_password(
    password: &[u8],
    secret: &[u8],
    request_authenticator: &Authenticator,
) -> Result<Vec<u8>, PasswordError> {
    if password.len() > MAX_LEN {
        return Err(PasswordError::TooLong);
    }
    let mut padded = Zeroizing::new([0; MAX_LEN]);
    for (to, from) in padded.iter_mut().zip(password) {
        *to = *from;
    }
    let blocks = password.len().div_ceil(BLOCK).max(1);
    let mut hidden = Vec::with_capacity(blocks * BLOCK);
    let mut previous = *request_authenticator;
    for block in padded.as_chunks::<BLOCK>().0.iter().take(blocks) {
        previous = md5(&[secret, &previous]);
        for (out, plain) in previous.iter_mut().zip(block) {
            *out ^= plain;
        }
        hidden.extend_from_slice(&previous);
    }
    Ok(hidden)
}
