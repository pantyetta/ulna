//! Changing the devices.

use ulna_auth::{MacAddress, VlanId};

use super::{AdminError, IfPresent, Put};
use crate::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    pub mac: String,
    pub vlan: Option<i32>,
}

/// Lists are in the order of the names, and begin after the given one.
impl Database {
    /// `search`: digits in lower case, without anything between them.
    pub async fn list_devices(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<DeviceEntry>, AdminError> {
        self.admin(self.postgresql.list_devices(search, after, limit))
            .await
    }

    pub async fn get_device(&self, mac: MacAddress) -> Result<Option<DeviceEntry>, AdminError> {
        self.admin(self.postgresql.get_device(&mac.to_string()))
            .await
    }

    pub async fn put_device(
        &self,
        mac: MacAddress,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<DeviceEntry>, AdminError> {
        self.admin(
            self.postgresql
                .put_device(&mac.to_string(), vlan, if_present),
        )
        .await
    }

    /// Returns whether there was one.
    pub async fn delete_device(&self, mac: MacAddress) -> Result<bool, AdminError> {
        self.admin(self.postgresql.delete_device(&mac.to_string()))
            .await
    }
}
