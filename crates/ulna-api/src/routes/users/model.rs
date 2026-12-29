//! Users as JSON.

use serde::{Deserialize, Serialize};
use ulna_database::admin::{PasswordKind, UserEntry};

use crate::request::{Secret, present};

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    #[default]
    Argon2,
    NtHash,
    Cleartext,
}

impl From<Storage> for PasswordKind {
    fn from(storage: Storage) -> Self {
        match storage {
            Storage::Argon2 => Self::Hash,
            Storage::NtHash => Self::NtHash,
            Storage::Cleartext => Self::Cleartext,
        }
    }
}

/// Without the password in any form.
#[derive(Serialize)]
pub struct User {
    name: String,
    /// `None` if the row is not valid; ulna refuses this user.
    storage: Option<Storage>,
    vlan: Option<i32>,
}

impl From<UserEntry> for User {
    fn from(entry: UserEntry) -> Self {
        Self {
            name: entry.name,
            storage: entry.password.map(|kind| match kind {
                PasswordKind::Hash => Storage::Argon2,
                PasswordKind::NtHash => Storage::NtHash,
                PasswordKind::Cleartext => Storage::Cleartext,
            }),
            vlan: entry.vlan,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub password: Secret,
    #[serde(default)]
    pub storage: Storage,
    pub vlan: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub password: Option<Secret>,
    pub storage: Option<Storage>,
    #[serde(default, deserialize_with = "present")]
    pub vlan: Option<Option<i64>>,
}
