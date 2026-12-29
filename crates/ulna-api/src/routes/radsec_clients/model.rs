//! RadSec clients as JSON.

use serde::{Deserialize, Serialize};
use ulna_database::RadSecClientRow;

use crate::request::present;

#[derive(Serialize)]
pub struct Client {
    name: String,
    certificate_name: String,
    address: Option<String>,
    mac_authentication: bool,
    status_server: bool,
}

impl From<RadSecClientRow> for Client {
    fn from(row: RadSecClientRow) -> Self {
        Self {
            name: row.name,
            certificate_name: row.certificate_name,
            address: row.address,
            mac_authentication: row.mac_authentication,
            status_server: row.status_server,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewClient {
    pub certificate_name: String,
    pub address: Option<String>,
    #[serde(default)]
    pub mac_authentication: bool,
    #[serde(default = "default_true")]
    pub status_server: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub certificate_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub address: Option<Option<String>>,
    pub mac_authentication: Option<bool>,
    pub status_server: Option<bool>,
}
