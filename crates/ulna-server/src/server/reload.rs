//! Replacing the configuration while the server runs.

use std::{path::PathBuf, sync::Arc};

use ulna_telemetry::{Telemetry, metrics::Metrics};

use super::log_warnings;
use crate::{
    clients::StoredClients,
    config::{Config, ConfigError, SharedConfig},
    health::Health,
    listener::{BindError, Listeners},
};

pub struct Reloader {
    path: PathBuf,
    /// What the process started with, for the settings a reload cannot change.
    initial: Arc<Config>,
    current: SharedConfig,
    clients: Arc<StoredClients>,
    health: Arc<Health>,
    metrics: Metrics,
}

impl Reloader {
    pub fn new(
        path: PathBuf,
        initial: Arc<Config>,
        current: SharedConfig,
        clients: Arc<StoredClients>,
        health: Arc<Health>,
        metrics: Metrics,
    ) -> Self {
        Self {
            path,
            initial,
            current,
            clients,
            health,
            metrics,
        }
    }

    /// Loads the file again and switches to it, all or nothing. On any error
    /// the current configuration stays in use.
    pub async fn reload(&self, listeners: &mut Listeners, telemetry: &Telemetry) {
        let path = self.path.clone();
        let loaded = tokio::task::spawn_blocking(move || Config::load(&path)).await;
        let result = match loaded {
            Ok(Ok(config)) => self.apply(config, listeners, telemetry),
            Ok(Err(e)) => Err(e.into()),
            Err(e) => Err(e.into()),
        };
        self.metrics.config_reloaded(result.is_ok());
        if let Err(error) = result {
            tracing::error!(%error, "reload failed, keeping the current configuration");
        }
    }

    fn apply(
        &self,
        config: Config,
        listeners: &mut Listeners,
        telemetry: &Telemetry,
    ) -> Result<(), ReloadError> {
        // Everything that can fail comes before the first change.
        let prepared = listeners.prepare(&config.listen())?;
        telemetry.set_log_filter(&config.telemetry.log_filter)?;
        for setting in needs_restart(&self.initial, &config) {
            tracing::warn!(setting, "changed, but takes effect only after a restart");
        }
        log_warnings(&config);
        config.report_expiry(&self.metrics);
        let clients = config.clients.len();
        self.current.store(Arc::new(config));
        self.clients.check_now();
        self.health.check_now();
        listeners.switch(prepared);
        tracing::info!(clients, "configuration reloaded");
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum ReloadError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Bind(#[from] BindError),
    #[error(transparent)]
    Filter(#[from] ulna_telemetry::FilterError),
    #[error("reload task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

fn needs_restart(initial: &Config, new: &Config) -> Vec<&'static str> {
    let mut settings = Vec::new();
    if initial.telemetry.otlp_endpoint != new.telemetry.otlp_endpoint {
        settings.push("telemetry.otlp_endpoint");
    }
    if initial.server.worker_threads != new.server.worker_threads {
        settings.push("server.worker_threads");
    }
    if initial.health != new.health {
        settings.push("health.listen");
    }
    settings
}
