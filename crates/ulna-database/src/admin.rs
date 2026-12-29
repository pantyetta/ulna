//! Changing the tables (design 0015). Not for the RADIUS server, whose role may
//! only read.

mod clients;
mod devices;
mod radsec_clients;
mod sessions;
mod users;

use sqlx::error::ErrorKind;

pub use self::{
    clients::{ClientChange, ClientEntry},
    devices::DeviceEntry,
    radsec_clients::RadSecClientChange,
    sessions::{SessionEntry, SessionFilter, SessionOwner},
    users::{NewPassword, PasswordKind, UserChange, UserEntry},
};
use crate::Database;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("another entry has the same value")]
    Conflict,
    #[error("the database refuses the value")]
    Refused,
    #[error("{0}")]
    Unavailable(String),
}

/// What to do if the entry is there already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfPresent {
    Replace,
    Keep,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Put<T> {
    Created(T),
    Replaced(T),
    /// Nothing changed.
    Kept,
}

impl Database {
    /// Fails if a change would, for want of a connection, a table or the
    /// permission to read it.
    pub async fn probe_all(&self) -> Result<(), AdminError> {
        self.admin(async {
            self.postgresql.probe().await?;
            self.postgresql.clients_version().await?;
            self.postgresql.get_client("").await?;
            self.postgresql.get_radsec_client("").await.map(drop)
        })
        .await
    }

    async fn admin<T>(
        &self,
        work: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Result<T, AdminError> {
        let result = tokio::time::timeout(self.timeout, work)
            .await
            .map_err(|_| {
                AdminError::Unavailable(format!(
                    "no answer from the database within {:?}",
                    self.timeout
                ))
            })?;
        result.map_err(|error| match error.as_database_error().map(|e| e.kind()) {
            Some(ErrorKind::UniqueViolation) => AdminError::Conflict,
            Some(ErrorKind::CheckViolation) => AdminError::Refused,
            _ => AdminError::Unavailable(error.to_string()),
        })
    }
}
