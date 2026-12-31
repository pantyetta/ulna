//! Changing the users.

use ulna_auth::VlanId;
use zeroize::Zeroizing;

use super::{AdminError, IfPresent, Put};
use crate::Database;

/// How the password of a user is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordKind {
    Hash,
    NtHash,
    Cleartext,
}

/// The column that [`PasswordKind`] names, as `ulna_auth` made or checked it.
pub struct NewPassword {
    pub kind: PasswordKind,
    pub value: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntry {
    pub name: String,
    /// `None` if the row is not valid.
    pub password: Option<PasswordKind>,
    pub vlan: Option<i32>,
}

/// `None` leaves things as they are.
#[derive(Default)]
pub struct UserChange {
    pub password: Option<NewPassword>,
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
        password: &NewPassword,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<UserEntry>, AdminError> {
        self.admin(self.postgresql.put_user(name, password, vlan, if_present))
            .await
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
