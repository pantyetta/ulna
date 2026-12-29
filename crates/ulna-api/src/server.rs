//! The running server, from start to stop.

use std::{error::Error, sync::Arc, time::Duration};

use axum::serve::Listener;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
};

use ulna_telemetry::metrics::HttpMetrics;

use crate::{actor::Peer, app::App, config::Config, routes::router, tls::Connections};

const REQUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Serves until a signal says to stop.
pub fn run(config: Config) -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(config))
}

async fn serve(config: Config) -> Result<(), Box<dyn Error>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let telemetry = ulna_telemetry::init(&config.telemetry)?;
    if config.database.is_exposed() {
        tracing::warn!(
            "database: password hashes cross the network; add sslmode=verify-full to the URL"
        );
    }
    let encrypted = config.tls.is_some();
    if !encrypted && !config.listen.ip().is_loopback() {
        tracing::warn!("without TLS: passwords and tokens cross the network to the proxy");
    }
    let connections = Connections::bind(config.listen, config.tls)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
    tracing::info!(encrypted, address = %connections.local_addr()?, "listening");

    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let app = Arc::new(App {
        database: config.database,
        keys: config.keys,
        tokens: config.tokens,
        hashing: Semaphore::new(cpus),
        metrics: HttpMetrics::new(if encrypted { "https" } else { "http" }),
    });
    let service = router(app).into_make_service_with_connect_info::<Peer>();
    let (stop, mut stopping) = watch::channel(());
    let server = axum::serve(connections, service).with_graceful_shutdown(async move {
        // An error means that the sender is gone, which is a stop, too.
        let _ = stopping.changed().await;
    });
    let mut server = tokio::spawn(server.into_future());
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
        ended = &mut server => ended??,
    }
    tracing::info!("stopping");
    drop(stop);
    if tokio::time::timeout(REQUEST_SHUTDOWN_TIMEOUT, server)
        .await
        .is_err()
    {
        tracing::warn!("gave up on requests that did not end");
    }
    let stop_telemetry = || telemetry.shutdown(TELEMETRY_SHUTDOWN_TIMEOUT);
    for error in tokio::task::spawn_blocking(stop_telemetry).await? {
        eprintln!("telemetry shutdown: {error}");
    }
    Ok(())
}
