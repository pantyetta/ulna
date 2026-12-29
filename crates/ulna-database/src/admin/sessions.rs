//! Reading the connections that ulna recorded (design 0016). Only ulna writes
//! them.

use ulna_auth::MacAddress;

use super::AdminError;
use crate::Database;

/// Times are in UTC, as in RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    pub id: i64,
    pub client: String,
    pub nas: String,
    pub session_id: String,
    pub multi_session_id: Option<String>,
    pub user_name: Option<String>,
    pub calling_station: Option<String>,
    pub called_station: Option<String>,
    pub nas_port: Option<String>,
    pub framed_ip: Option<String>,
    pub started_at: String,
    pub updated_at: String,
    pub stopped_at: Option<String>,
    pub duration_seconds: Option<i64>,
    pub input_octets: Option<i64>,
    pub output_octets: Option<i64>,
    pub input_packets: Option<i64>,
    pub output_packets: Option<i64>,
    pub terminate_cause: Option<String>,
}

/// `None` does not matter.
#[derive(Debug, Default)]
pub struct SessionFilter {
    pub user: Option<String>,
    /// As [`ulna_auth::MacAddress`] writes it.
    pub mac: Option<String>,
    pub client: Option<String>,
    /// Whether the connection lasts.
    pub active: Option<bool>,
}

/// Whose connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOwner {
    User(String),
    Device(MacAddress),
}

impl Database {
    /// Returns how many there were. After an error, some may be left.
    pub async fn delete_sessions(&self, owner: &SessionOwner) -> Result<u64, AdminError> {
        let mut total = 0;
        loop {
            let deleted = self.admin(self.postgresql.delete_sessions(owner)).await?;
            if deleted == 0 {
                return Ok(total);
            }
            total += deleted;
        }
    }

    /// The newest first, and only those older than the given one.
    pub async fn list_sessions(
        &self,
        filter: &SessionFilter,
        after: Option<i64>,
        limit: i64,
    ) -> Result<Vec<SessionEntry>, AdminError> {
        self.admin(self.postgresql.list_sessions(filter, after, limit))
            .await
    }

    pub async fn get_session(&self, id: i64) -> Result<Option<SessionEntry>, AdminError> {
        self.admin(self.postgresql.get_session(id)).await
    }
}
