//! Changing the clients.

use super::{AdminError, IfPresent, Put};
use crate::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEntry {
    pub name: String,
    pub address: String,
    pub require_message_authenticator: bool,
    pub mac_authentication: bool,
    pub status_server: bool,
}

/// `None` leaves things as they are.
#[derive(Default)]
pub struct ClientChange {
    pub address: Option<String>,
    /// From [`crate::Keys::encrypt`].
    pub secret: Option<String>,
    pub require_message_authenticator: Option<bool>,
    pub mac_authentication: Option<bool>,
    pub status_server: Option<bool>,
}

/// Lists are in the order of the names, and begin after the given one.
impl Database {
    pub async fn list_clients(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<ClientEntry>, AdminError> {
        self.admin(self.postgresql.list_clients(search, after, limit))
            .await
    }

    pub async fn get_client(&self, name: &str) -> Result<Option<ClientEntry>, AdminError> {
        self.admin(self.postgresql.get_client(name)).await
    }

    /// The address must be a network without host bits.
    pub async fn put_client(
        &self,
        client: &ClientEntry,
        secret: &str,
        if_present: IfPresent,
    ) -> Result<Put<ClientEntry>, AdminError> {
        self.admin(self.postgresql.put_client(client, secret, if_present))
            .await
    }

    pub async fn change_client(
        &self,
        name: &str,
        change: &ClientChange,
    ) -> Result<Option<ClientEntry>, AdminError> {
        self.admin(self.postgresql.change_client(name, change))
            .await
    }

    /// Returns whether there was one.
    pub async fn delete_client(&self, name: &str) -> Result<bool, AdminError> {
        self.admin(self.postgresql.delete_client(name)).await
    }
}
