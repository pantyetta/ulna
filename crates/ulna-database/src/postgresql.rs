//! PostgreSQL.

mod admin;
mod clients;
mod schema;

use std::{net::IpAddr, num::NonZeroU32, str::FromStr, sync::OnceLock};

use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use tracing::{Instrument, Span, log::LevelFilter};
use zeroize::Zeroizing;

use crate::{UrlError, UserRow};

const USERS: &str =
    "SELECT password_hash, nt_hash, password, vlan FROM ulna_users WHERE name = $1 LIMIT 2";
const DEVICES: &str = "SELECT vlan FROM ulna_devices WHERE mac = $1 LIMIT 2";

pub(crate) struct PostgreSql {
    options: PgConnectOptions,
    max_connections: NonZeroU32,
    /// Made on first use, because that needs a running Tokio.
    pool: OnceLock<PgPool>,
}

/// The options hold a password.
impl std::fmt::Debug for PostgreSql {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgreSql").finish_non_exhaustive()
    }
}

type Row = (Option<String>, Option<String>, Option<String>, Option<i32>);

impl PostgreSql {
    pub fn new(url: &str, max_connections: NonZeroU32) -> Result<Self, UrlError> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| UrlError::Invalid)?
            .application_name("ulna")
            .log_statements(LevelFilter::Off);
        Ok(Self {
            options,
            max_connections,
            pool: OnceLock::new(),
        })
    }

    pub fn is_exposed(&self) -> bool {
        let host = self.options.get_host();
        let local = self.options.get_socket().is_some()
            || host.starts_with('/')
            || host == "localhost"
            || (host.trim_matches(['[', ']']).parse::<IpAddr>()).is_ok_and(|ip| ip.is_loopback());
        !local && !matches!(self.options.get_ssl_mode(), PgSslMode::VerifyFull)
    }

    fn pool(&self) -> &PgPool {
        self.pool.get_or_init(|| {
            PgPoolOptions::new()
                .max_connections(self.max_connections.get())
                .connect_lazy_with(self.options.clone())
        })
    }

    /// Up to two rows, to notice when a name is not unique.
    pub async fn users(&self, name: &str) -> Result<Vec<UserRow>, sqlx::Error> {
        let rows: Vec<Row> = sqlx::query_as(USERS)
            .bind(name)
            .fetch_all(self.pool())
            .instrument(span("ulna_users"))
            .await?;
        Ok(rows
            .into_iter()
            .map(|(password_hash, nt_hash, password, vlan)| UserRow {
                password_hash: password_hash.map(Zeroizing::new),
                nt_hash: nt_hash.map(Zeroizing::new),
                password: password.map(Zeroizing::new),
                vlan,
            })
            .collect())
    }

    /// The VLAN in each row: up to two rows, as above.
    pub async fn devices(&self, mac: &str) -> Result<Vec<Option<i32>>, sqlx::Error> {
        sqlx::query_scalar(DEVICES)
            .bind(mac)
            .fetch_all(self.pool())
            .instrument(span("ulna_devices"))
            .await
    }

    pub async fn probe(&self) -> Result<(), sqlx::Error> {
        // Neither can exist.
        self.users("").await?;
        self.devices("").await?;
        Ok(())
    }
}

/// Shows how much of an authentication was spent waiting for the database.
fn span(relation: &'static str) -> Span {
    tracing::info_span!(
        "db.lookup",
        otel.kind = "client",
        db.system.name = "postgresql",
        db.operation.name = "SELECT",
        db.collection.name = relation,
    )
}
