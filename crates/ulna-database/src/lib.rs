//! Users, devices and clients from an SQL database (designs 0005 and 0014), and
//! connections to it (design 0016). Each kind of database is a module below;
//! all of them use the relations `ulna_users`, `ulna_devices`, `ulna_clients`,
//! `ulna_radsec_clients` and `ulna_sessions`.

mod accounting;
pub mod admin;
mod migration;
mod postgresql;
mod secret;

use std::{num::NonZeroU32, time::Duration};

use secrecy::{ExposeSecret, SecretString};
use ulna_auth::{
    Credential, CredentialStore, Device, DeviceStore, MacAddress, StoreError, User, VlanId,
};
use zeroize::Zeroizing;

pub use self::migration::{MigrationError, Versions};
use self::postgresql::PostgreSql;
pub use self::secret::Keys;

/// The hash of a random password that nobody kept, for users that do not exist.
const DECOY: &str = "$argon2id$v=19$m=19456,t=2,p=1$ukYvAYAuL+34vuHg4vh/5A$TDZdzSe4oBTvK88yRnVr6uU2W/56H/W05yNcuL6l11I";

/// Nobody waits for the list, which can be long.
const CLIENTS_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Options {
    pub url: SecretString,
    pub max_connections: NonZeroU32,
    /// For one lookup, including the wait for a connection.
    pub timeout: Duration,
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
    password_hash: Option<Zeroizing<String>>,
    nt_hash: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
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
        only(rows)?.map(from_row).transpose()
    }

    fn decoy(&self) -> Option<Credential> {
        Credential::password_hash(DECOY).ok()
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

fn from_row(row: UserRow) -> Result<User, StoreError> {
    let vlan = vlan(row.vlan)?;
    let credential = match (row.password_hash, row.nt_hash, row.password) {
        (Some(hash), None, None) => Credential::password_hash(&hash),
        (None, Some(hash), None) => Credential::nt_hash(&hash),
        (None, None, Some(password)) => Credential::cleartext(password.as_bytes()),
        _ => {
            return Err(invalid_entry(
                "exactly one of password_hash, nt_hash and password must be set",
            ));
        }
    }
    .map_err(|e| invalid_entry(&e.to_string()))?;
    Ok(User { credential, vlan })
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
    fn the_decoy_is_a_usable_hash() {
        let database = open("postgres://u@h/r").unwrap();
        assert!(matches!(
            database.decoy(),
            Some(Credential::PasswordHash(_))
        ));
    }

    #[test]
    fn rows_need_exactly_one_valid_credential() {
        let row = |hash: Option<&str>, nt: Option<&str>, password: Option<&str>| {
            let own = |s: Option<&str>| s.map(|s| Zeroizing::new(s.to_owned()));
            from_row(UserRow {
                password_hash: own(hash),
                nt_hash: own(nt),
                password: own(password),
                vlan: None,
            })
            .map(|user| user.credential)
        };
        let nt = "44ebba8d5312b8d611474411f56989ae";
        assert!(matches!(
            row(Some(DECOY), None, None),
            Ok(Credential::PasswordHash(_))
        ));
        assert!(matches!(
            row(None, Some(nt), None),
            Ok(Credential::NtHash(_))
        ));
        assert!(matches!(
            row(None, None, Some("pw")),
            Ok(Credential::Cleartext(_))
        ));
        for bad in [
            row(None, None, None),
            row(None, Some(nt), Some("pw")),
            row(Some("md5abc"), None, None),
            row(None, Some("xyz"), None),
            row(None, None, Some("")),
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
