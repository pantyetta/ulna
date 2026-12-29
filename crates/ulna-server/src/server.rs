//! The running server, from start to stop.

mod reload;
mod signals;

use std::{
    error::Error,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ulna_telemetry::{Telemetry, metrics::Metrics};

use self::{
    reload::Reloader,
    signals::{Signal, Signals},
};
use crate::{config::Config, listener::Listeners, pipeline::Pipeline};

const REQUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Serves until a signal says to stop.
pub fn run(path: PathBuf) -> Result<(), Box<dyn Error>> {
    let config = Config::load(&path)?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = config.server.worker_threads {
        runtime.worker_threads(threads.get());
    }
    runtime
        .enable_all()
        .build()?
        .block_on(serve(path, Arc::new(config)))
}

async fn serve(path: PathBuf, config: Arc<Config>) -> Result<(), Box<dyn Error>> {
    // First, because an unhandled SIGHUP kills the process.
    let mut signals = Signals::new()?;
    let telemetry = ulna_telemetry::init(&ulna_telemetry::Config {
        service_name: "ulna".into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        otlp_endpoint: config.telemetry.otlp_endpoint.clone(),
        log_filter: config.telemetry.log_filter.clone(),
    })?;
    log_warnings(&config);
    probe_database(Arc::clone(&config));

    let clients = config.clients().len();
    let current = Arc::new(ArcSwap::new(Arc::clone(&config)));
    let metrics = Metrics::new();
    let pipeline = Arc::new(Pipeline::new(Arc::clone(&current), metrics.clone()));
    tokio::spawn(sweep(Arc::clone(&pipeline)));
    let mut listeners = Listeners::new(pipeline);
    listeners.switch(listeners.prepare(&config.server.listen)?);
    let reloader = Reloader::new(path, config, current, metrics);
    tracing::info!(clients, "started");

    while signals.next().await == Signal::Reload {
        reloader.reload(&mut listeners, &telemetry).await;
    }

    tracing::info!("stopping");
    listeners.shutdown(REQUEST_SHUTDOWN_TIMEOUT).await;
    stop_telemetry(telemetry).await
}

async fn stop_telemetry(telemetry: Telemetry) -> Result<(), Box<dyn Error>> {
    let errors =
        tokio::task::spawn_blocking(|| telemetry.shutdown(TELEMETRY_SHUTDOWN_TIMEOUT)).await?;
    for error in errors {
        eprintln!("telemetry shutdown: {error}");
    }
    Ok(())
}

fn log_warnings(config: &Config) {
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
}

/// Reports a database that does not work before somebody needs it. The server
/// runs anyway: the database may come back.
fn probe_database(config: Arc<Config>) {
    tokio::spawn(async move {
        let Some(database) = &config.directory.database else {
            return;
        };
        match database.probe().await {
            Ok(()) => tracing::info!("database ready"),
            Err(error) => {
                tracing::error!(%error, "database not ready: users in it get no reply");
            }
        }
    });
}

/// Forgets what clients never came back for.
async fn sweep(pipeline: Arc<Pipeline>) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        pipeline.eap.sweep(Instant::now());
    }
}
