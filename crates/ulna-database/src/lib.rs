//! Users and devices from an SQL database (design 0005). Each kind of database
//! is a module below; all of them read the relations `ulna_users` and
//! `ulna_devices`.

mod migration;
mod postgresql;

use std::{num::NonZeroU32, time::Duration};

use secrecy::{ExposeSecret, SecretString};
use ulna_auth::{Credential, CredentialStore, DeviceStore, MacAddress, StoreError};
use zeroize::Zeroizing;

pub use self::migration::{MigrationError, Versions};
use self::postgresql::PostgreSql;

/// The hash of a random password that nobody kept, for users that do not exist.
const DECOY: &str = "$argon2id$v=19$m=19456,t=2,p=1$ukYvAYAuL+34vuHg4vh/5A$TDZdzSe4oBTvK88yRnVr6uU2W/56H/W05yNcuL6l11I";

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

/// A row of `ulna_users`.
struct UserRow {
    password_hash: Option<Zeroizing<String>>,
    nt_hash: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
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

    async fn in_time<T>(
        &self,
        work: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Result<T, StoreError> {
        match tokio::time::timeout(self.timeout, work).await {
            Ok(result) => result.map_err(|e| StoreError::Unavailable(e.to_string())),
            Err(_) => Err(StoreError::Unavailable(format!(
                "no answer from the database within {:?}",
                self.timeout
            ))),
        }
    }
}

impl CredentialStore for Database {
    async fn lookup(&self, user: &[u8]) -> Result<Option<Credential>, StoreError> {
        // No row can have such a name, and the database would report an error.
        let Some(name) = std::str::from_utf8(user).ok().filter(|n| !n.contains('\0')) else {
            return Ok(None);
        };
        let mut rows = self.in_time(self.postgresql.users(name)).await?;
        let row = rows.pop();
        if !rows.is_empty() {
            return Err(invalid_entry("the user has several rows"));
        }
        row.map(credential).transpose()
    }

    fn decoy(&self) -> Option<Credential> {
        Credential::password_hash(DECOY).ok()
    }
}

impl DeviceStore for Database {
    async fn contains(&self, device: MacAddress) -> Result<bool, StoreError> {
        let mac = device.to_string();
        self.in_time(self.postgresql.has_device(&mac)).await
    }
}

fn credential(row: UserRow) -> Result<Credential, StoreError> {
    match (row.password_hash, row.nt_hash, row.password) {
        (Some(hash), None, None) => Credential::password_hash(&hash),
        (None, Some(hash), None) => Credential::nt_hash(&hash),
        (None, None, Some(password)) => Credential::cleartext(password.as_bytes()),
        _ => {
            return Err(invalid_entry(
                "exactly one of password_hash, nt_hash and password must be set",
            ));
        }
    }
    .map_err(|e| invalid_entry(&e.to_string()))
}

/// The log of the authentication says who it was, if names are to be logged.
fn invalid_entry(problem: &str) -> StoreError {
    tracing::error!(problem, "invalid user in the database");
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
            credential(UserRow {
                password_hash: own(hash),
                nt_hash: own(nt),
                password: own(password),
            })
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
}
