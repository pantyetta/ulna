//! The running server, from start to stop.

mod reload;
mod signals;

use std::{
    error::Error,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use ulna_telemetry::{Telemetry, metrics::Metrics};

use self::{
    reload::Reloader,
    signals::{Signal, Signals},
};
use crate::{
    clients::StoredClients,
    config::Config,
    health::{Health, HealthListener},
    listener::Listeners,
    open_sessions,
    pipeline::Pipeline,
    retention,
    shared::Shared,
};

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
        service_version: crate::VERSION.into(),
        otlp_endpoint: config.telemetry.otlp_endpoint.clone(),
        log_filter: config.telemetry.log_filter.clone(),
    })?;
    log_warnings(&config);

    let clients = config.clients.len();
    let current = Arc::new(Shared::new(Arc::clone(&config)));
    let metrics = Metrics::new();
    config.report_expiry(&metrics);
    let stored = Arc::new(StoredClients::new(&config));
    let health = Arc::new(Health::new(&config, Arc::clone(&stored)));
    let pipeline = Pipeline::new(
        Arc::clone(&current),
        Arc::clone(&stored),
        Arc::clone(&health),
        metrics.clone(),
    );
    let pipeline = Arc::new(pipeline);
    tokio::spawn(sweep(Arc::clone(&pipeline)));
    let mut listeners = Listeners::new(
        pipeline,
        Arc::clone(&current),
        Arc::clone(&stored),
        metrics.clone(),
    );
    listeners.switch(listeners.prepare(&config.listen())?);
    if let Some(endpoint) = &config.health {
        let listener = HealthListener::bind(endpoint.listen).await.map_err(|e| {
            format!(
                "cannot listen on {} for health checks: {e}",
                endpoint.listen
            )
        })?;
        tokio::spawn(listener.serve(Arc::clone(&health)));
    }
    tokio::spawn({
        let (health, current, metrics) =
            (Arc::clone(&health), Arc::clone(&current), metrics.clone());
        async move { health.watch(current, metrics).await }
    });
    tokio::spawn({
        let (stored, current, metrics) =
            (Arc::clone(&stored), Arc::clone(&current), metrics.clone());
        async move { stored.watch(current, metrics).await }
    });
    tokio::spawn(retention::watch(Arc::clone(&current)));
    tokio::spawn(open_sessions::watch(Arc::clone(&current), metrics.clone()));
    let reloader = Reloader::new(path, config, current, stored, Arc::clone(&health), metrics);
    tracing::info!(clients, "started");

    while signals.next().await == Signal::Reload {
        reloader.reload(&mut listeners, &telemetry).await;
    }

    tracing::info!("stopping");
    health.stop();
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

/// Forgets what clients never came back for.
async fn sweep(pipeline: Arc<Pipeline>) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        pipeline.eap.sweep(Instant::now());
    }
}
