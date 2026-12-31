//! Changing the RadSec clients.

use super::{AdminError, IfPresent, Put};
use crate::{Database, RadSecClientRow};

/// `None` leaves things as they are.
#[derive(Default)]
pub struct RadSecClientChange {
    pub certificate_name: Option<String>,
    /// `Some(None)` lets it connect from anywhere.
    pub address: Option<Option<String>>,
    pub mac_authentication: Option<bool>,
    pub status_server: Option<bool>,
}

/// Lists are in the order of the names, and begin after the given one.
impl Database {
    pub async fn list_radsec_clients(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<RadSecClientRow>, AdminError> {
        self.admin(self.postgresql.list_radsec_clients(search, after, limit))
            .await
    }

    pub async fn get_radsec_client(
        &self,
        name: &str,
    ) -> Result<Option<RadSecClientRow>, AdminError> {
        self.admin(self.postgresql.get_radsec_client(name)).await
    }

    /// The address must be a network without host bits.
    pub async fn put_radsec_client(
        &self,
        client: &RadSecClientRow,
        if_present: IfPresent,
    ) -> Result<Put<RadSecClientRow>, AdminError> {
        self.admin(self.postgresql.put_radsec_client(client, if_present))
            .await
    }

    pub async fn change_radsec_client(
        &self,
        name: &str,
        change: &RadSecClientChange,
    ) -> Result<Option<RadSecClientRow>, AdminError> {
        self.admin(self.postgresql.change_radsec_client(name, change))
            .await
    }

    /// Returns whether there was one.
    pub async fn delete_radsec_client(&self, name: &str) -> Result<bool, AdminError> {
        self.admin(self.postgresql.delete_radsec_client(name)).await
    }
}
