//! The configuration file as written, before validation.

use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
};

use secrecy::SecretString;
use serde::{Deserialize, Deserializer, de::Error as _};

use super::{HealthEndpoint, Server, Telemetry, default_true};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawConfig {
    pub server: Server,
    #[serde(default)]
    pub telemetry: Telemetry,
    pub health: Option<HealthEndpoint>,
    pub database: Option<RawDatabase>,
    pub accounting: Option<RawAccounting>,
    pub radsec: Option<RawRadSec>,
    pub eap: Option<RawEap>,
    #[serde(default)]
    pub clients: Vec<RawClient>,
    #[serde(default)]
    pub users: Vec<RawUser>,
    #[serde(default)]
    pub devices: Vec<RawDevice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawClient {
    pub name: String,
    pub address: String,
    pub secret: Option<RawSecret>,
    pub secret_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub require_message_authenticator: bool,
    #[serde(default)]
    pub mac_authentication: bool,
    #[serde(default = "default_true")]
    pub status_server: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDatabase {
    pub url: Option<RawSecret>,
    pub url_file: Option<PathBuf>,
    pub clients_key_file: Option<PathBuf>,
    #[serde(default = "default_max_connections")]
    pub max_connections: NonZeroU32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAccounting {
    #[serde(default)]
    pub listen: Vec<SocketAddr>,
    pub keep_days: i32,
    pub interim_interval: Option<u32>,
    #[serde(default = "default_accounting_inflight")]
    pub max_inflight: NonZeroUsize,
    #[serde(default = "default_accounting_connections")]
    pub max_connections: NonZeroU32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRadSec {
    pub listen: Vec<SocketAddr>,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub client_ca_file: PathBuf,
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
    #[serde(default = "default_radsec_connections")]
    pub max_connections: NonZeroUsize,
    #[serde(default)]
    pub clients: Vec<RawRadSecClient>,
    #[serde(default)]
    pub clients_in_database: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRadSecClient {
    pub name: String,
    pub certificate_name: String,
    pub address: Option<String>,
    #[serde(default)]
    pub mac_authentication: bool,
    #[serde(default = "default_true")]
    pub status_server: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawEap {
    pub methods: Vec<RawMethod>,
    pub certificate_file: Option<PathBuf>,
    pub private_key_file: Option<PathBuf>,
    pub ocsp_response_file: Option<PathBuf>,
    #[serde(default = "default_fragment_size")]
    pub fragment_size: usize,
    pub tls: Option<RawTls>,
    pub peap: Option<RawPeap>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum RawMethod {
    Tls,
    Ttls,
    Peap,
    Md5,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawTls {
    pub client_ca_file: PathBuf,
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeap {
    #[serde(default)]
    pub require_crypto_binding: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawUser {
    pub name: String,
    pub password: Option<RawSecret>,
    pub password_hash: Option<RawSecret>,
    pub nt_hash: Option<RawSecret>,
    pub vlan: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDevice {
    pub mac: String,
    pub vlan: Option<i64>,
}

pub(super) struct RawSecret(pub SecretString);

impl<'de> Deserialize<'de> for RawSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // The default error quotes the value.
        String::deserialize(d)
            .map(|s| Self(s.into()))
            .map_err(|_| D::Error::custom("expected a string"))
    }
}

fn default_max_connections() -> NonZeroU32 {
    const { NonZeroU32::new(10).unwrap() }
}

fn default_accounting_connections() -> NonZeroU32 {
    const { NonZeroU32::new(5).unwrap() }
}

fn default_accounting_inflight() -> NonZeroUsize {
    const { NonZeroUsize::new(1024).unwrap() }
}

fn default_radsec_connections() -> NonZeroUsize {
    const { NonZeroUsize::new(4096).unwrap() }
}

/// Clients commonly wait for 3 to 5 seconds.
fn default_timeout_ms() -> NonZeroU64 {
    const { NonZeroU64::new(2000).unwrap() }
}

fn default_fragment_size() -> usize {
    1024
}
