//! Users as JSON.

use serde::{Deserialize, Serialize};
use ulna_database::admin::UserEntry;

use crate::request::{Secret, present};

/// Without the password in any form.
#[derive(Serialize)]
pub struct User {
    name: String,
    vlan: Option<i32>,
}

impl From<UserEntry> for User {
    fn from(entry: UserEntry) -> Self {
        Self {
            name: entry.name,
            vlan: entry.vlan,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub password: Secret,
    pub vlan: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub password: Option<Secret>,
    #[serde(default, deserialize_with = "present")]
    pub vlan: Option<Option<i64>>,
}
