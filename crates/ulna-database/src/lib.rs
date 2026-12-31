//! Users, devices and clients from an SQL database (designs 0005 and 0014), and
//! connections to it (design 0016). Each kind of database is a module below;
//! all of them use the relations `ulna_users`, `ulna_devices`, `ulna_clients`,
//! `ulna_radsec_clients` and `ulna_sessions`.

mod accounting;
pub mod admin;
mod migration;
mod postgresql;
mod secret;

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use secrecy::{ExposeSecret, SecretString};
use ulna_auth::{
    CredentialStore, Device, DeviceStore, MacAddress, Password, StoreError, User, VlanId,
};

pub use self::migration::{MigrationError, Versions};
use self::postgresql::PostgreSql;
pub use self::secret::Keys;

/// Nobody waits for the list, which can be long.
const CLIENTS_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Options {
    pub url: SecretString,
    pub max_connections: NonZeroU32,
    /// For one lookup, including the wait for a connection.
    pub timeout: Duration,
    /// For the passwords of users. Only who authenticates them needs it.
    pub keys: Option<Arc<Keys>>,
}

/// Never quotes the URL, which holds a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("the URL must begin with postgres://")]
    UnknownKind,
    #[error("the URL is not valid")]
    Invalid,
}

/// Connects when first used, and again whenever the connection is lost.
#[derive(Debug)]
pub struct Database {
    postgresql: PostgreSql,
    timeout: Duration,
    keys: Option<Arc<Keys>>,
}

/// Connections to the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connections {
    pub used: u32,
    pub idle: u32,
    pub max: u32,
}

/// A row of `ulna_clients`, not checked yet.
#[derive(Debug)]
pub struct ClientRow {
    pub name: String,
    pub address: String,
    /// For [`Keys::decrypt`].
    pub secret: String,
    pub require_message_authenticator: bool,
    pub mac_authentication: bool,
    pub status_server: bool,
}

/// A row of `ulna_radsec_clients`, not checked yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadSecClientRow {
    pub name: String,
    pub certificate_name: String,
    pub address: Option<String>,
    pub mac_authentication: bool,
    pub status_server: bool,
}

/// A row of `ulna_users`.
struct UserRow {
    /// For [`Keys::decrypt_password`].
    encrypted_password: String,
    vlan: Option<i32>,
}

impl Database {
    pub fn new(options: &Options) -> Result<Self, UrlError> {
        let url = options.url.expose_secret();
        if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
            return Err(UrlError::UnknownKind);
        }
        Ok(Self {
            postgresql: PostgreSql::new(url, options.max_connections)?,
            timeout: options.timeout,
            keys: options.keys.clone(),
        })
    }

    /// Whether others on the network could read or replace what the database
    /// sends.
    #[must_use]
    pub fn is_exposed(&self) -> bool {
        self.postgresql.is_exposed()
    }

    /// Fails if a lookup would, be it for want of a connection, a table or a
    /// permission.
    pub async fn probe(&self) -> Result<(), StoreError> {
        self.in_time(self.postgresql.probe()).await
    }

    /// As they are right now.
    #[must_use]
    pub fn connections(&self) -> Connections {
        let (open, idle) = self.postgresql.connections();
        Connections {
            used: open.saturating_sub(idle),
            idle,
            max: self.postgresql.max_connections(),
        }
    }

    /// Changes whenever a client does.
    pub async fn clients_version(&self) -> Result<i64, StoreError> {
        self.in_time(self.postgresql.clients_version()).await
    }

    /// All of them.
    pub async fn clients(&self) -> Result<Vec<ClientRow>, StoreError> {
        within(CLIENTS_TIMEOUT, self.postgresql.clients()).await
    }

    /// All of them.
    pub async fn radsec_clients(&self) -> Result<Vec<RadSecClientRow>, StoreError> {
        within(CLIENTS_TIMEOUT, self.postgresql.radsec_clients()).await
    }

    async fn in_time<T>(
        &self,
        work: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Result<T, StoreError> {
        within(self.timeout, work).await
    }
}

async fn within<T>(
    timeout: Duration,
    work: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, StoreError> {
    match tokio::time::timeout(timeout, work).await {
        Ok(result) => result.map_err(|e| StoreError::Unavailable(e.to_string())),
        Err(_) => Err(StoreError::Unavailable(format!(
            "no answer from the database within {timeout:?}"
        ))),
    }
}

impl CredentialStore for Database {
    async fn lookup(&self, user: &[u8]) -> Result<Option<User>, StoreError> {
        // No row can have such a name, and the database would report an error.
        let Some(name) = std::str::from_utf8(user).ok().filter(|n| !n.contains('\0')) else {
            return Ok(None);
        };
        let rows = self.in_time(self.postgresql.users(name)).await?;
        let user = |row| from_row(name, row, self.keys.as_deref());
        only(rows)?.map(user).transpose()
    }
}

impl DeviceStore for Database {
    async fn lookup(&self, device: MacAddress) -> Result<Option<Device>, StoreError> {
        let mac = device.to_string();
        let rows = self.in_time(self.postgresql.devices(&mac)).await?;
        let device = |number| vlan(number).map(|vlan| Device { vlan });
        only(rows)?.map(device).transpose()
    }
}

fn only<T>(mut rows: Vec<T>) -> Result<Option<T>, StoreError> {
    let row = rows.pop();
    if rows.is_empty() {
        Ok(row)
    } else {
        Err(invalid_entry("there are several rows for one name"))
    }
}

/// A number that is not a VLAN must not lead to the default one.
fn vlan(number: Option<i32>) -> Result<Option<VlanId>, StoreError> {
    number
        .map(|n| VlanId::new(n.into()).ok_or_else(|| invalid_entry("vlan is not 1 to 4094")))
        .transpose()
}

fn from_row(name: &str, row: UserRow, keys: Option<&Keys>) -> Result<User, StoreError> {
    let vlan = vlan(row.vlan)?;
    let keys = keys.ok_or_else(|| invalid_entry("clients_key_file is not set"))?;
    let password = keys.decrypt_password(name, &row.encrypted_password);
    let password = password.map_err(invalid_entry)?;
    let password = Password::new(password.expose_secret());
    let password = password.ok_or_else(|| invalid_entry("the password is empty"))?;
    Ok(User { password, vlan })
}

/// The log of the authentication says who it was, if names are to be logged.
fn invalid_entry(problem: &str) -> StoreError {
    tracing::error!(problem, "invalid entry in the database");
    StoreError::InvalidEntry
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(url: &str) -> Result<Database, UrlError> {
        Database::new(&Options {
            url: url.into(),
            max_connections: NonZeroU32::MIN,
            timeout: Duration::from_secs(1),
            keys: None,
        })
    }

    #[test]
    fn urls_are_checked_and_never_shown() {
        assert_eq!(open("mysql://h/db").unwrap_err(), UrlError::UnknownKind);
        for bad in [
            "postgres://u:s3cret@h:port/db",
            "postgres://u:s3cret@h/db?sslmode=x",
        ] {
            let error = open(bad).unwrap_err();
            assert_eq!(error, UrlError::Invalid);
            assert!(!error.to_string().contains("s3cret"));
        }
        let database = open("postgres://u:s3cret@h/db").unwrap();
        assert!(!format!("{database:?}").contains("s3cret"));
    }

    #[test]
    fn only_verified_tls_or_the_same_host_is_safe() {
        for (url, exposed) in [
            ("postgres://u@db.example/r", true),
            ("postgres://u@db.example/r?sslmode=require", true),
            ("postgres://u@db.example/r?sslmode=verify-ca", true),
            ("postgres://u@db.example/r?sslmode=verify-full", false),
            ("postgres://u@localhost/r", false),
            ("postgres://u@127.0.0.1/r", false),
            ("postgres://u@[::1]/r", false),
            ("postgres:///r?host=/run/postgresql", false),
        ] {
            assert_eq!(open(url).unwrap().is_exposed(), exposed, "{url}");
        }
    }

    #[test]
    fn a_password_is_good_for_one_name_and_key() {
        let keys = |line: &[u8]| Keys::parse(line).unwrap();
        let own = keys(b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        let other = keys(b"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=");
        let text = own.encrypt_password("a", "wonderland").unwrap();
        let empty = own.encrypt_password("a", "").unwrap();
        let read = |name: &str, keys: Option<&Keys>, text: &str| {
            let row = UserRow {
                encrypted_password: text.to_owned(),
                vlan: None,
            };
            from_row(name, row, keys)
        };
        assert!(read("a", Some(&own), &text).is_ok());
        for bad in [
            read("b", Some(&own), &text),
            read("a", Some(&other), &text),
            read("a", None, &text),
            read("a", Some(&own), &empty),
            read("a", Some(&own), "wonderland"),
        ] {
            assert!(matches!(bad, Err(StoreError::InvalidEntry)));
        }
    }

    #[test]
    fn a_wrong_vlan_is_not_the_default_one() {
        assert!(matches!(vlan(None), Ok(None)));
        assert!(matches!(vlan(Some(30)), Ok(Some(_))));
        for number in [-1, 0, 4095] {
            assert!(matches!(vlan(Some(number)), Err(StoreError::InvalidEntry)));
        }
    }
}
