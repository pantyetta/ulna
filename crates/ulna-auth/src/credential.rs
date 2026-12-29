//! What the server knows about a user's password.

use std::{fmt, sync::Arc};

use argon2::{Params, password_hash::phc::PasswordHash};
use secrecy::SecretSlice;

/// How a user's password is stored.
#[derive(Clone)]
pub enum Credential {
    /// Argon2.
    PasswordHash(Arc<PasswordHash>),
    Cleartext(Arc<SecretSlice<u8>>),
}

/// Never quotes the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("the password is empty")]
    Empty,
    #[error("the password hash is not a valid Argon2 hash; use `ulna hash-password`")]
    InvalidHash,
}

impl Credential {
    pub fn cleartext(password: &[u8]) -> Result<Self, CredentialError> {
        if password.is_empty() {
            return Err(CredentialError::Empty);
        }
        Ok(Self::Cleartext(Arc::new(password.to_vec().into())))
    }

    pub fn password_hash(phc: &str) -> Result<Self, CredentialError> {
        let hash = PasswordHash::new(phc).map_err(|_| CredentialError::InvalidHash)?;
        let usable = hash.algorithm.as_str().starts_with("argon2")
            && hash.salt.is_some()
            && hash.hash.is_some()
            && Params::try_from(&hash).is_ok();
        if !usable {
            return Err(CredentialError::InvalidHash);
        }
        Ok(Self::PasswordHash(Arc::new(hash)))
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PasswordHash(_) => "PasswordHash([REDACTED])",
            Self::Cleartext(_) => "Cleartext([REDACTED])",
        })
    }
}
