//! Whether the server is ready to authenticate (design 0012).

mod http;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::Notify;
use ulna_telemetry::metrics::{DatabasePool, Metrics};

pub use self::http::HealthListener;
use crate::{
    clients::StoredClients,
    config::{Config, SharedConfig},
};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// What the last check found, for everyone who asks.
#[derive(Debug, Default)]
pub struct Health {
    clients: Arc<StoredClients>,
    working: AtomicBool,
    accounting: AtomicBool,
    stopping: AtomicBool,
    check_now: Notify,
}

impl Health {
    /// Without a database there is nothing to wait for.
    #[must_use]
    pub fn new(config: &Config, clients: Arc<StoredClients>) -> Self {
        Self {
            clients,
            working: config.directory.database.is_none().into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.working.load(Ordering::Relaxed)
            && self.clients.is_loaded()
            && !self.stopping.load(Ordering::Relaxed)
    }

    /// Whether reports about connections can be stored. Apart from
    /// [`Self::is_ready`], because users can log in without that.
    #[must_use]
    pub fn is_accounting_ready(&self) -> bool {
        self.accounting.load(Ordering::Relaxed) && !self.stopping.load(Ordering::Relaxed)
    }

    /// The configuration changed.
    pub fn check_now(&self) {
        self.check_now.notify_one();
    }

    /// From now on, the server is not ready whatever the checks find.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// Checks for as long as the server runs.
    pub async fn watch(&self, config: SharedConfig, metrics: Metrics) {
        // `None` until the first check, so that its result is always logged.
        let mut before = None;
        let mut accounting_before = None;
        loop {
            let snapshot = config.load();
            // Before the checks, which use some themselves.
            report_connections(&snapshot, &metrics);
            let (result, accounting) = tokio::join!(check(&snapshot), check_accounting(&snapshot));
            let error = result.err();
            let working = error.is_none();
            if before != Some(working) {
                match error {
                    Some(error) => {
                        tracing::error!(%error, "database not ready: users in it get no reply");
                    }
                    None if snapshot.directory.database.is_some() => {
                        tracing::info!("database ready");
                    }
                    None => {}
                }
                before = Some(working);
            }
            self.working.store(working, Ordering::Relaxed);
            metrics.ready(self.is_ready());
            let recording = accounting.as_ref().map(Result::is_ok);
            metrics.accounting_ready(recording);
            if accounting_before != recording {
                match accounting {
                    Some(Err(error)) => {
                        tracing::error!(%error, "accounting not ready: its requests get no reply");
                    }
                    Some(Ok(())) => tracing::info!("accounting ready"),
                    None => {}
                }
                accounting_before = recording;
            }
            self.accounting
                .store(recording == Some(true), Ordering::Relaxed);
            tokio::select! {
                () = tokio::time::sleep(CHECK_INTERVAL) => {}
                () = self.check_now.notified() => {}
            }
        }
    }
}

fn report_connections(config: &Config, metrics: &Metrics) {
    let accounting = config.accounting.as_ref().map(|a| &a.database);
    let pools = [
        ("authentication", config.directory.database.as_ref()),
        ("accounting", accounting),
    ];
    let pools: Vec<_> = (pools.into_iter())
        .filter_map(|(name, database)| {
            let now = database?.connections();
            Some(DatabasePool {
                name,
                used: now.used,
                idle: now.idle,
                max: now.max,
            })
        })
        .collect();
    metrics.database_connections(&pools);
}

async fn check(config: &Config) -> Result<(), ulna_auth::StoreError> {
    match &config.directory.database {
        Some(database) => database.probe().await,
        None => Ok(()),
    }
}

/// `None` if there is no accounting.
async fn check_accounting(config: &Config) -> Option<Result<(), ulna_auth::StoreError>> {
    let accounting = config.accounting.as_ref()?;
    Some(accounting.database.probe_accounting().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_only_between_the_first_success_and_the_stop() {
        let config = Config::for_test(ulna_eap::Config {
            methods: Vec::new(),
            fragment_size: 1024,
        });
        let health = Health {
            clients: Arc::new(StoredClients::new(&config)),
            ..Health::default()
        };
        assert!(!health.is_ready());
        health.working.store(true, Ordering::Relaxed);
        assert!(health.is_ready());
        health.stop();
        health.working.store(true, Ordering::Relaxed);
        assert!(!health.is_ready());
    }
}
