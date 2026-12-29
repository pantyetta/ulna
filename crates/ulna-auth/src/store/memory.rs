//! Users and devices held in memory, from the configuration file.

use std::collections::HashMap;

use super::{CredentialStore, Device, DeviceStore, StoreError, User};
use crate::{Credential, MacAddress};

/// Users held in memory.
#[derive(Debug, Default)]
pub struct StaticStore {
    users: HashMap<Vec<u8>, User>,
    decoy: Option<Credential>,
}

impl StaticStore {
    /// Returns false, changing nothing, if the user already exists.
    pub fn insert(&mut self, name: &[u8], user: impl Into<User>) -> bool {
        if self.users.contains_key(name) {
            return false;
        }
        let user = user.into();
        if self.decoy.is_none() && matches!(user.credential, Credential::PasswordHash(_)) {
            self.decoy = Some(user.credential.clone());
        }
        self.users.insert(name.to_vec(), user);
        true
    }
}

impl CredentialStore for StaticStore {
    async fn lookup(&self, user: &[u8]) -> Result<Option<User>, StoreError> {
        Ok(self.users.get(user).cloned())
    }

    fn decoy(&self) -> Option<Credential> {
        self.decoy.clone()
    }
}

/// Devices held in memory.
#[derive(Debug, Default)]
pub struct Devices(HashMap<MacAddress, Device>);

impl Devices {
    /// Returns false, changing nothing, if the device already exists.
    pub fn insert(&mut self, mac: MacAddress, device: Device) -> bool {
        if self.0.contains_key(&mac) {
            return false;
        }
        self.0.insert(mac, device);
        true
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl DeviceStore for Devices {
    async fn lookup(&self, device: MacAddress) -> Result<Option<Device>, StoreError> {
        Ok(self.0.get(&device).copied())
    }
}
