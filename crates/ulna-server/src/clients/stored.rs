//! The clients in the database. Each server keeps all of them in memory, and
//! reads them again when their version changes (design 0014).

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use tokio::sync::Notify;
use ulna_auth::StoreError;
use ulna_database::{ClientRow, Database};

use super::{Client, ClientTable, Keys, parse_network};
use crate::config::{Config, SharedConfig};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How many bad rows to log one by one.
const MAX_LOGGED_PROBLEMS: usize = 10;

#[derive(Debug, thiserror::Error)]
enum LoadError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("none of the {0} rows is usable; is it the right key? The first problem: {1}")]
    NothingUsable(usize, String),
    #[error("the task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

#[derive(Debug, Default)]
pub struct StoredClients {
    table: ArcSwap<ClientTable>,
    /// Whether the table was read once, if there is one to read.
    loaded: AtomicBool,
    check_now: Notify,
}

/// Which clients are in memory.
struct Seen {
    config: Arc<Config>,
    version: i64,
}

impl StoredClients {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        Self {
            loaded: source(config).is_none().into(),
            ..Self::default()
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Relaxed)
    }

    pub fn table(&self) -> impl std::ops::Deref<Target = Arc<ClientTable>> {
        self.table.load()
    }

    /// The configuration changed.
    pub fn check_now(&self) {
        self.check_now.notify_one();
    }

    /// Checks for as long as the server runs. On any error the clients in
    /// memory stay in use.
    pub async fn watch(&self, config: SharedConfig) {
        let mut seen = None;
        let mut failing = false;
        loop {
            match self.refresh(&config.load_full(), &mut seen).await {
                Ok(()) => failing = false,
                Err(error) if !failing => {
                    failing = true;
                    tracing::error!(%error, "cannot read the clients in the database, keeping those known");
                }
                Err(_) => {}
            }
            tokio::select! {
                () = tokio::time::sleep(CHECK_INTERVAL) => {}
                () = self.check_now.notified() => {}
            }
        }
    }

    async fn refresh(
        &self,
        config: &Arc<Config>,
        seen: &mut Option<Seen>,
    ) -> Result<(), LoadError> {
        let Some((database, keys)) = source(config) else {
            self.table.store(Arc::default());
            self.loaded.store(true, Ordering::Relaxed);
            *seen = None;
            return Ok(());
        };
        // Before the clients: if they change in between, the next check finds
        // another version.
        let version = database.clients_version().await?;
        if (seen.as_ref()).is_some_and(|s| Arc::ptr_eq(&s.config, config) && s.version == version) {
            return Ok(());
        }
        let started = Instant::now();
        let rows = database.clients().await?;
        let keys = Arc::clone(keys);
        let table = tokio::task::spawn_blocking(move || build(rows, &keys)).await??;
        tracing::info!(
            clients = table.len(),
            version,
            took_ms = started.elapsed().as_millis() as u64,
            "read the clients in the database"
        );
        self.table.store(Arc::new(table));
        self.loaded.store(true, Ordering::Relaxed);
        *seen = Some(Seen {
            config: Arc::clone(config),
            version,
        });
        Ok(())
    }
}

fn source(config: &Config) -> Option<(&Database, &Arc<Keys>)> {
    Some((
        config.directory.database.as_ref()?,
        config.client_keys.as_ref()?,
    ))
}

fn build(rows: Vec<ClientRow>, keys: &Keys) -> Result<ClientTable, LoadError> {
    let total = rows.len();
    let mut table = ClientTable::default();
    let mut problems = Vec::new();
    let mut short_secrets = 0;
    for row in rows {
        let name = row.name.clone();
        let network = match parse_network(&row.address) {
            Ok(network) => network,
            Err(problem) => {
                problems.push((name, problem));
                continue;
            }
        };
        let problem = match client(row, network, keys) {
            Ok(client) => {
                short_secrets += usize::from(client.has_short_secret());
                if table.insert(client) {
                    continue;
                }
                format!("{network} is already used by another client")
            }
            Err(problem) => problem,
        };
        // Its packets must not count as those of a client with a wider network.
        table.block(network);
        problems.push((name, problem));
    }
    if table.is_empty()
        && let Some((_, first)) = problems.first()
    {
        return Err(LoadError::NothingUsable(total, first.clone()));
    }
    for (client, problem) in problems.iter().take(MAX_LOGGED_PROBLEMS) {
        tracing::error!(client, problem, "invalid client in the database");
    }
    if problems.len() > MAX_LOGGED_PROBLEMS {
        tracing::error!(count = problems.len(), "invalid clients in the database");
    }
    if short_secrets > 0 {
        tracing::warn!(
            count = short_secrets,
            "clients in the database have short secrets"
        );
    }
    Ok(table)
}

fn client(row: ClientRow, network: ipnet::IpNet, keys: &Keys) -> Result<Client, String> {
    let secret = keys.decrypt(&row.name, &row.secret)?;
    Client {
        name: row.name,
        network,
        secret,
        require_message_authenticator: row.require_message_authenticator,
        mac_authentication: row.mac_authentication,
        status_server: row.status_server,
    }
    .validate()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::find;

    fn row(keys: &Keys, name: &str, address: &str) -> ClientRow {
        ClientRow {
            name: name.into(),
            address: address.into(),
            secret: keys.encrypt(name, b"0123456789abcdef").unwrap(),
            require_message_authenticator: true,
            mac_authentication: false,
            status_server: true,
        }
    }

    #[test]
    fn a_bad_row_blocks_its_network_and_no_other() {
        let keys = Keys::parse(b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        let mut stolen = row(&keys, "stolen", "192.0.2.7/32");
        stolen.secret = row(&keys, "wide", "192.0.2.0/24").secret;
        let rows = vec![
            row(&keys, "wide", "192.0.2.0/24"),
            stolen,
            row(&keys, "twice", "192.0.2.8/32"),
            row(&keys, "again", "192.0.2.8/32"),
            row(&keys, "nowhere", "nonsense"),
        ];
        let table = build(rows, &keys).unwrap();
        assert_eq!(table.len(), 1);
        let none = ClientTable::default();
        let found = |source: &str| find([&none, &table], source.parse().unwrap()).is_some();
        assert!(found("192.0.2.1"));
        assert!(!found("192.0.2.7"));
        assert!(!found("192.0.2.8"));
    }

    #[test]
    fn a_wrong_key_is_an_error_but_an_empty_table_is_not() {
        let keys = Keys::parse(b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        let other = Keys::parse(b"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=").unwrap();
        let rows = vec![row(&keys, "a", "192.0.2.1")];
        assert!(matches!(
            build(rows, &other),
            Err(LoadError::NothingUsable(1, _))
        ));
        assert!(build(Vec::new(), &keys).unwrap().is_empty());
    }
}
