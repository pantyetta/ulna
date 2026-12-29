//! Replacing the configuration while the server runs.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ulna_telemetry::{Telemetry, metrics::Metrics};

use crate::{
    config::{Config, ConfigError},
    listener::{BindError, Listeners},
    pipeline::Pipeline,
};

/// The configuration in use. Take one snapshot with `load_full` per packet and
/// keep it until the reply is sent, so a reload never changes it midway.
pub type SharedConfig = Arc<ArcSwap<Config>>;

pub struct Reloader {
    path: PathBuf,
    current: SharedConfig,
    /// What the process started with, for the settings a reload cannot change.
    initial: Arc<Config>,
    metrics: Metrics,
    listeners: Listeners,
}

impl Reloader {
    /// Starts listening as `config` says.
    pub fn start(path: PathBuf, config: Config, metrics: Metrics) -> Result<Self, BindError> {
        let initial = Arc::new(config);
        let current = Arc::new(ArcSwap::new(Arc::clone(&initial)));
        let pipeline = Pipeline::new(Arc::clone(&current), metrics.clone());
        let pipeline = Arc::new(pipeline);
        tokio::spawn(sweep(Arc::clone(&pipeline)));
        let mut listeners = Listeners::new(pipeline);
        let prepared = listeners.prepare(&initial.server.listen)?;
        listeners.switch(prepared);
        Ok(Self {
            path,
            current,
            initial,
            metrics,
            listeners,
        })
    }

    pub async fn shutdown(self, timeout: Duration) {
        self.listeners.shutdown(timeout).await;
    }

    /// Loads the file again and switches to it, all or nothing. On any error
    /// the current configuration stays in use.
    pub async fn reload(&mut self, telemetry: &Telemetry) {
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

    fn apply(&mut self, config: Config, telemetry: &Telemetry) -> Result<(), ReloadError> {
        // Everything that can fail comes before the first change.
        let prepared = self.listeners.prepare(&config.server.listen)?;
        telemetry.set_log_filter(&config.telemetry.log_filter)?;
        for setting in needs_restart(&self.initial, &config) {
            tracing::warn!(setting, "changed, but takes effect only after a restart");
        }
        log_warnings(&config);
        let clients = config.clients().len();
        self.current.store(Arc::new(config));
        self.listeners.switch(prepared);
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

pub fn log_warnings(config: &Config) {
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
}

async fn sweep(pipeline: Arc<Pipeline>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        pipeline.eap.sweep(Instant::now());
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
