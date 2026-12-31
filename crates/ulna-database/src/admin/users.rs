//! Changing the users.

use ulna_auth::VlanId;

use super::{AdminError, IfPresent, Put};
use crate::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntry {
    pub name: String,
    pub vlan: Option<i32>,
}

/// `None` leaves things as they are.
#[derive(Default)]
pub struct UserChange {
    /// From [`Keys::encrypt_password`](crate::Keys::encrypt_password).
    pub password: Option<String>,
    pub vlan: Option<Option<VlanId>>,
}

/// Lists are in the order of the names, and begin after the given one.
impl Database {
    pub async fn list_users(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<UserEntry>, AdminError> {
        self.admin(self.postgresql.list_users(search, after, limit))
            .await
    }

    pub async fn get_user(&self, name: &str) -> Result<Option<UserEntry>, AdminError> {
        self.admin(self.postgresql.get_user(name)).await
    }

    pub async fn put_user(
        &self,
        name: &str,
        encrypted_password: &str,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<UserEntry>, AdminError> {
        let put = self
            .postgresql
            .put_user(name, encrypted_password, vlan, if_present);
        self.admin(put).await
    }

    /// `None` means that there is no such user.
    pub async fn change_user(
        &self,
        name: &str,
        change: &UserChange,
    ) -> Result<Option<UserEntry>, AdminError> {
        self.admin(self.postgresql.change_user(name, change)).await
    }

    /// Returns whether there was one.
    pub async fn delete_user(&self, name: &str) -> Result<bool, AdminError> {
        self.admin(self.postgresql.delete_user(name)).await
    }
}
