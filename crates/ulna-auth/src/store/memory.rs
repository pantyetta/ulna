//! Users held in memory, from the configuration file.

use std::collections::HashMap;

use super::{CredentialStore, StoreError};
use crate::Credential;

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
