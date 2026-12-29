//! Everyone the server knows: those in the configuration file first, then those
//! in the database.

use ulna_auth::{
    Credential, CredentialStore, DeviceStore, Devices, MacAddress, StaticStore, StoreError,
};
use ulna_database::Database;

#[derive(Debug, Default)]
pub struct Directory {
    pub users: StaticStore,
    pub devices: Devices,
    pub database: Option<Database>,
}

impl CredentialStore for Directory {
    async fn lookup(&self, user: &[u8]) -> Result<Option<Credential>, StoreError> {
        if let Some(credential) = self.users.lookup(user).await? {
            return Ok(Some(credential));
        }
        match &self.database {
            Some(database) => database.lookup(user).await,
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
    async fn contains(&self, device: MacAddress) -> Result<bool, StoreError> {
        if self.devices.contains(device).await? {
            return Ok(true);
        }
        match &self.database {
            Some(database) => database.contains(device).await,
            None => Ok(false),
        }
    }
}
