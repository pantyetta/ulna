//! Replacing the configuration while the server runs.

use std::{path::PathBuf, sync::Arc};

use arc_swap::ArcSwap;
use ulna_telemetry::{Telemetry, metrics::Metrics};

use crate::config::{Config, ConfigError};

/// The configuration in use. Take one snapshot with `load_full` per packet and
/// keep it until the reply is sent, so a reload never changes it midway.
pub type SharedConfig = Arc<ArcSwap<Config>>;

pub struct Reloader {
    path: PathBuf,
    current: SharedConfig,
    /// What the process started with, for the settings a reload cannot change.
    initial: Arc<Config>,
    metrics: Metrics,
}

impl Reloader {
    #[must_use]
    pub fn new(path: PathBuf, config: Config, metrics: Metrics) -> Self {
        let initial = Arc::new(config);
        Self {
            path,
            current: Arc::new(ArcSwap::new(Arc::clone(&initial))),
            initial,
            metrics,
        }
    }

    #[must_use]
    pub fn shared(&self) -> SharedConfig {
        Arc::clone(&self.current)
    }

    /// Loads the file again and switches to it, all or nothing. On any error
    /// the current configuration stays in use.
    pub async fn reload(&self, telemetry: &Telemetry) {
        let path = self.path.clone();
        let loaded = tokio::task::spawn_blocking(move || Config::load(&path)).await;
        let result = match loaded {
            Ok(Ok(config)) => self.apply(config, telemetry),
            Ok(Err(e)) => Err(e.into()),
            Err(e) => Err(e.into()),
        };
        self.metrics.config_reloaded(result.is_ok());
        if let Err(error) = result {
            tracing::error!(%error, "reload failed, keeping the current configuration");
        }
    }

    fn apply(&self, config: Config, telemetry: &Telemetry) -> Result<(), ReloadError> {
        telemetry.set_log_filter(&config.telemetry.log_filter)?;
        for setting in needs_restart(&self.initial, &config) {
            tracing::warn!(setting, "changed, but takes effect only after a restart");
        }
        log_warnings(&config);
        let clients = config.clients().len();
        self.current.store(Arc::new(config));
        tracing::info!(clients, "configuration reloaded");
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum ReloadError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Filter(#[from] ulna_telemetry::FilterError),
    #[error("reload task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

pub fn log_warnings(config: &Config) {
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
}

fn needs_restart(initial: &Config, new: &Config) -> Vec<&'static str> {
    let mut settings = Vec::new();
    if initial.telemetry.otlp_endpoint != new.telemetry.otlp_endpoint {
        settings.push("telemetry.otlp_endpoint");
    }
    if initial.server.worker_threads != new.server.worker_threads {
        settings.push("server.worker_threads");
    }
    settings
}
