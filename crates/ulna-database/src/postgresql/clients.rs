//! Reading the clients (design 0014).

use sqlx::{FromRow, Row as _, postgres::PgRow};

use super::{PostgreSql, span};
use crate::{ClientRow, RadSecClientRow};

const VERSION: &str = "SELECT version FROM ulna_clients_version";
const CLIENTS: &str = "SELECT name, address::text, secret, require_message_authenticator, \
                       mac_authentication, status_server FROM ulna_clients";

macro_rules! radsec_client {
    () => {
        "name, certificate_name, address::text AS address, mac_authentication, status_server"
    };
}
pub(super) use radsec_client;

const RADSEC_CLIENTS: &str = concat!("SELECT ", radsec_client!(), " FROM ulna_radsec_clients");

type Row = (String, String, String, bool, bool, bool);

impl FromRow<'_, PgRow> for RadSecClientRow {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            certificate_name: row.try_get("certificate_name")?,
            address: row.try_get("address")?,
            mac_authentication: row.try_get("mac_authentication")?,
            status_server: row.try_get("status_server")?,
        })
    }
}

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

    pub async fn radsec_clients(&self) -> Result<Vec<RadSecClientRow>, sqlx::Error> {
        use tracing::Instrument;
        sqlx::query_as(RADSEC_CLIENTS)
            .fetch_all(self.pool())
            .instrument(span("SELECT", "ulna_radsec_clients"))
            .await
    }
}
