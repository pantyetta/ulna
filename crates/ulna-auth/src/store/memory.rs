//! Users and devices held in memory, from the configuration file.

use std::collections::{HashMap, HashSet};

use super::{CredentialStore, DeviceStore, StoreError};
use crate::{Credential, MacAddress};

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

/// Devices held in memory.
#[derive(Debug, Default)]
pub struct Devices(HashSet<MacAddress>);

impl Devices {
    /// Returns whether the device is new.
    pub fn insert(&mut self, device: MacAddress) -> bool {
        self.0.insert(device)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl DeviceStore for Devices {
    async fn contains(&self, device: MacAddress) -> Result<bool, StoreError> {
        Ok(self.0.contains(&device))
    }
}
