//! Reading the clients (design 0014).

use super::{PostgreSql, span};
use crate::ClientRow;

const VERSION: &str = "SELECT version FROM ulna_clients_version";
const CLIENTS: &str = "SELECT name, address::text, secret, require_message_authenticator, \
                       mac_authentication, status_server FROM ulna_clients";

type Row = (String, String, String, bool, bool, bool);

impl PostgreSql {
    /// No span: this happens every few seconds.
    pub async fn clients_version(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(VERSION).fetch_one(self.pool()).await
    }

    pub async fn clients(&self) -> Result<Vec<ClientRow>, sqlx::Error> {
        use tracing::Instrument;
        let rows: Vec<Row> = sqlx::query_as(CLIENTS)
            .fetch_all(self.pool())
            .instrument(span("SELECT", "ulna_clients"))
            .await?;
        let row = |(name, address, secret, authenticator, mac, status): Row| ClientRow {
            name,
            address,
            secret,
            require_message_authenticator: authenticator,
            mac_authentication: mac,
            status_server: status,
        };
        Ok(rows.into_iter().map(row).collect())
    }
}
