//! Clients as JSON.

use serde::{Deserialize, Serialize};
use ulna_database::admin::ClientEntry;

use crate::request::Secret;

/// Without the shared secret.
#[derive(Serialize)]
pub struct Client {
    name: String,
    address: String,
    require_message_authenticator: bool,
    mac_authentication: bool,
    status_server: bool,
}

impl From<ClientEntry> for Client {
    fn from(entry: ClientEntry) -> Self {
        Self {
            name: entry.name,
            address: entry.address,
            require_message_authenticator: entry.require_message_authenticator,
            mac_authentication: entry.mac_authentication,
            status_server: entry.status_server,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewClient {
    pub address: String,
    pub secret: Secret,
    #[serde(default = "default_true")]
    pub require_message_authenticator: bool,
    #[serde(default)]
    pub mac_authentication: bool,
    #[serde(default = "default_true")]
    pub status_server: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub address: Option<String>,
    pub secret: Option<Secret>,
    pub require_message_authenticator: Option<bool>,
    pub mac_authentication: Option<bool>,
    pub status_server: Option<bool>,
}
