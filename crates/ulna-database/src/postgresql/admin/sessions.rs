//! The statements for `ulna_sessions` that read and delete.

use sqlx::{FromRow, Row, postgres::PgRow};
use tracing::Instrument;

use super::super::{PostgreSql, span};
use crate::admin::{SessionEntry, SessionFilter, SessionOwner};

macro_rules! utc {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS ",
            $column,
            ", "
        )
    };
}

macro_rules! select {
    ($rest:literal) => {
        concat!(
            "SELECT id, client, nas, session_id, multi_session_id, user_name, calling_station, \
             called_station, nas_port, framed_ip, ",
            utc!("started_at"),
            utc!("updated_at"),
            utc!("stopped_at"),
            "duration_seconds, input_octets, output_octets, input_packets, output_packets, \
             terminate_cause FROM ulna_sessions ",
            $rest
        )
    };
}

const LIST: &str = select!(
    "WHERE ($1::bigint IS NULL OR id < $1) AND ($2::text IS NULL OR user_name = $2) \
     AND ($3::text IS NULL OR calling_station = $3) AND ($4::text IS NULL OR client = $4) \
     AND ($5::boolean IS NULL OR (stopped_at IS NULL) = $5) ORDER BY id DESC LIMIT $6"
);
const GET: &str = select!("WHERE id = $1");

/// Only some at once, to stay within the time for one statement.
const DELETE_USER: &str = "DELETE FROM ulna_sessions WHERE id IN \
     (SELECT id FROM ulna_sessions WHERE user_name = $1 LIMIT 1000)";
const DELETE_DEVICE: &str = "DELETE FROM ulna_sessions WHERE id IN \
     (SELECT id FROM ulna_sessions WHERE calling_station = $1 LIMIT 1000)";

impl FromRow<'_, PgRow> for SessionEntry {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            client: row.try_get("client")?,
            nas: row.try_get("nas")?,
            session_id: row.try_get("session_id")?,
            multi_session_id: row.try_get("multi_session_id")?,
            user_name: row.try_get("user_name")?,
            calling_station: row.try_get("calling_station")?,
            called_station: row.try_get("called_station")?,
            nas_port: row.try_get("nas_port")?,
            framed_ip: row.try_get("framed_ip")?,
            started_at: row.try_get("started_at")?,
            updated_at: row.try_get("updated_at")?,
            stopped_at: row.try_get("stopped_at")?,
            duration_seconds: row.try_get("duration_seconds")?,
            input_octets: row.try_get("input_octets")?,
            output_octets: row.try_get("output_octets")?,
            input_packets: row.try_get("input_packets")?,
            output_packets: row.try_get("output_packets")?,
            terminate_cause: row.try_get("terminate_cause")?,
        })
    }
}

impl PostgreSql {
    pub async fn list_sessions(
        &self,
        filter: &SessionFilter,
        after: Option<i64>,
        limit: i64,
    ) -> Result<Vec<SessionEntry>, sqlx::Error> {
        sqlx::query_as(LIST)
            .bind(after)
            .bind(&filter.user)
            .bind(&filter.mac)
            .bind(&filter.client)
            .bind(filter.active)
            .bind(limit)
            .fetch_all(self.pool())
            .instrument(span("SELECT", "ulna_sessions"))
            .await
    }

    pub async fn delete_sessions(&self, owner: &SessionOwner) -> Result<u64, sqlx::Error> {
        let (sql, value) = match owner {
            SessionOwner::User(name) => (DELETE_USER, name.clone()),
            SessionOwner::Device(mac) => (DELETE_DEVICE, mac.to_string()),
        };
        let statement = sqlx::query(sql).bind(value).execute(self.pool());
        let result = statement
            .instrument(span("DELETE", "ulna_sessions"))
            .await?;
        Ok(result.rows_affected())
    }

    pub async fn get_session(&self, id: i64) -> Result<Option<SessionEntry>, sqlx::Error> {
        self.one(span("SELECT", "ulna_sessions"), sqlx::query(GET).bind(id))
            .await
    }
}
