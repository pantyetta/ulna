//! What the server knows about a user's password.

use std::{fmt, sync::Arc};

use argon2::{Params, password_hash::phc::PasswordHash};
use secrecy::SecretSlice;
use zeroize::Zeroizing;

/// How a user's password is stored.
#[derive(Clone)]
pub enum Credential {
    /// Argon2.
    PasswordHash(Arc<PasswordHash>),
    Cleartext(Arc<SecretSlice<u8>>),
    /// As good as the password itself for MS-CHAP-V2.
    NtHash(Arc<Zeroizing<[u8; 16]>>),
}

/// Never quotes the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("the password is empty")]
    Empty,
    #[error("the password hash is not a valid Argon2 hash; use `ulna hash-password`")]
    InvalidHash,
    #[error("the NT hash is not 32 hexadecimal digits; use `ulna hash-password --nt`")]
    InvalidNtHash,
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

    pub fn nt_hash(hex: &str) -> Result<Self, CredentialError> {
        let (digits, []) = hex.as_bytes().as_chunks::<2>() else {
            return Err(CredentialError::InvalidNtHash);
        };
        let digit = |c: u8| char::from(c).to_digit(16);
        let mut hash = Zeroizing::new([0; 16]);
        if digits.len() != hash.len() {
            return Err(CredentialError::InvalidNtHash);
        }
        for (octet, [high, low]) in hash.iter_mut().zip(digits) {
            let value = digit(*high).zip(digit(*low)).map(|(h, l)| h * 16 + l);
            *octet = value.ok_or(CredentialError::InvalidNtHash)? as u8;
        }
        Ok(Self::NtHash(Arc::new(hash)))
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PasswordHash(_) => "PasswordHash([REDACTED])",
            Self::Cleartext(_) => "Cleartext([REDACTED])",
            Self::NtHash(_) => "NtHash([REDACTED])",
        })
    }
}
