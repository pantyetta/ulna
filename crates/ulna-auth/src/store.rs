//! Where credentials come from.

use std::{collections::HashMap, fmt, sync::Arc};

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

/// The store could not answer. This is not the same as an unknown user: the
/// request gets no reply, so that the client can try another server.
#[derive(Debug, thiserror::Error)]
#[error("user store unavailable: {0}")]
pub struct StoreError(pub String);

pub trait CredentialStore: Send + Sync {
    /// `None` means that there is no such user.
    fn lookup(
        &self,
        user: &[u8],
    ) -> impl Future<Output = Result<Option<Credential>, StoreError>> + Send;

    /// A credential to spend time on when the user does not exist, so that the
    /// delay does not tell. The result of checking it is ignored.
    fn decoy(&self) -> Option<Credential>;
}

/// Users held in memory.
#[derive(Debug, Default)]
pub struct StaticStore {
    users: HashMap<Vec<u8>, Credential>,
    decoy: Option<Credential>,
}

impl StaticStore {
    /// Returns false, changing nothing, if the user already exists.
    pub fn insert(&mut self, user: &[u8], credential: Credential) -> bool {
        if self.users.contains_key(user) {
            return false;
        }
        if self.decoy.is_none() && matches!(credential, Credential::PasswordHash(_)) {
            self.decoy = Some(credential.clone());
        }
        self.users.insert(user.to_vec(), credential);
        true
    }
}

impl CredentialStore for StaticStore {
    async fn lookup(&self, user: &[u8]) -> Result<Option<Credential>, StoreError> {
        Ok(self.users.get(user).cloned())
    }

    fn decoy(&self) -> Option<Credential> {
        self.decoy.clone()
    }
}
