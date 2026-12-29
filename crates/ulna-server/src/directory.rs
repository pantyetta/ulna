//! Everyone the server knows: those in the configuration file first, then those
//! in the database.

use ulna_auth::{
    Credential, CredentialStore, Device, DeviceStore, Devices, MacAddress, StaticStore, StoreError,
    User,
};
use ulna_database::Database;

#[derive(Debug, Default)]
pub struct Directory {
    pub users: StaticStore,
    pub devices: Devices,
    pub database: Option<Database>,
}

impl CredentialStore for Directory {
    async fn lookup(&self, user: &[u8]) -> Result<Option<User>, StoreError> {
        if let Some(user) = self.users.lookup(user).await? {
            return Ok(Some(user));
        }
        match &self.database {
            Some(database) => CredentialStore::lookup(database, user).await,
            None => Ok(None),
        }
    }

    fn decoy(&self) -> Option<Credential> {
        self.users
            .decoy()
            .or_else(|| self.database.as_ref()?.decoy())
    }
}

impl DeviceStore for Directory {
    async fn lookup(&self, device: MacAddress) -> Result<Option<Device>, StoreError> {
        if let Some(device) = self.devices.lookup(device).await? {
            return Ok(Some(device));
        }
        match &self.database {
            Some(database) => DeviceStore::lookup(database, device).await,
            None => Ok(None),
        }
    }
}
