//! The running server, from start to stop.

use std::{error::Error, sync::Arc, time::Duration};

use axum::serve::Listener;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

use crate::{
    actor::Peer,
    app::App,
    config::Config,
    cookie::LoginCookie,
    password::Passwords,
    routes::router,
    store::Store,
    telemetry::{self, HttpMetrics, LoginMetrics},
    tls::Connections,
};

const REQUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(12);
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
    let telemetry = telemetry::init(&config.telemetry)?;
    warn(&config);
    let encrypted = config.tls.is_some();
    let connections = Connections::bind(config.listen, config.tls)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
    tracing::info!(encrypted, address = %connections.local_addr()?, "listening");

    let app = Arc::new(App {
        store: Store::open(config.database),
        ulna_api: config.ulna_api,
        passwords: Passwords::new()?,
        cookie: LoginCookie::new(config.origin.starts_with("https:")),
        origin: config.origin,
        address_header: config.address_header,
        web: config.web,
        metrics: HttpMetrics::new(),
        logins: LoginMetrics::new(),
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

fn warn(config: &Config) {
    if config.database.is_exposed() {
        tracing::warn!("database: its password is not protected; add sslmode=verify-full");
    }
    if config.ulna_api.is_exposed() {
        tracing::warn!("ulna_api: the token and passwords cross the network in the clear");
    }
    if !config.origin.starts_with("https:") {
        tracing::warn!("public_url is not https: only use this on your own computer");
    }
    if config.web.is_none() {
        tracing::warn!("web_directory is not set: there is only the API, without pages");
    }
}
