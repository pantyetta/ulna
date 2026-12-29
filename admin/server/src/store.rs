//! The own database: administrators, who has logged in, and who did what.

mod actions;
mod administrators;
mod logins;
mod schema;

use std::{net::IpAddr, num::NonZeroU32, str::FromStr, time::Duration};

use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use tracing::{Span, log::LevelFilter};

pub use self::{actions::Subject, schema::LATEST};

pub struct Options {
    connect: PgConnectOptions,
    max_connections: NonZeroU32,
    timeout: Duration,
}

impl Options {
    pub fn new(url: &str, max_connections: NonZeroU32, timeout: Duration) -> Result<Self, String> {
        const PROBLEM: &str = "the URL must be like postgres://user:password@host/database";
        // sqlx takes any scheme.
        if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
            return Err(PROBLEM.into());
        }
        // The error may quote the URL, which has a password.
        let connect = PgConnectOptions::from_str(url)
            .map_err(|_| PROBLEM)?
            .application_name("ulna-admin")
            .log_statements(LevelFilter::Off);
        Ok(Self {
            connect,
            max_connections,
            timeout,
        })
    }

    /// Whether others on the network could read what is sent.
    pub fn is_exposed(&self) -> bool {
        let host = self.connect.get_host();
        let local = self.connect.get_socket().is_some()
            || host.starts_with('/')
            || host == "localhost"
            || (host.trim_matches(['[', ']']).parse::<IpAddr>()).is_ok_and(|ip| ip.is_loopback());
        !local && !matches!(self.connect.get_ssl_mode(), PgSslMode::VerifyFull)
    }
}

/// Shows how much of a request was spent waiting for the database. One for each
/// piece of work, named after what matters in it.
fn span(operation: &'static str, relation: &'static str) -> Span {
    tracing::info_span!(
        "db.query",
        otel.name = %format_args!("{operation} {relation}"),
        otel.kind = "client",
        db.system.name = "postgresql",
        db.operation.name = operation,
        db.collection.name = relation,
    )
}

pub struct Store {
    pool: PgPool,
}

impl Store {
    /// For the server: gives up on a slow database. Needs a running Tokio.
    pub fn open(options: Options) -> Self {
        let limit = options.timeout.as_millis().to_string();
        let connect = options.connect.options([("statement_timeout", limit)]);
        Self::with(connect, options.max_connections, options.timeout)
    }

    /// For changes of the tables, which take as long as they take.
    pub fn open_patiently(options: Options) -> Self {
        Self::with(options.connect, NonZeroU32::MIN, options.timeout)
    }

    fn with(connect: PgConnectOptions, max: NonZeroU32, timeout: Duration) -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(max.get())
            .acquire_timeout(timeout)
            .connect_lazy_with(connect);
        Self { pool }
    }
}
