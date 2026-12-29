use std::{error::Error, time::Duration};

use tokio::signal::unix::{SignalKind, signal};
use ulna_telemetry::Config;

const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Environment variables until the configuration file exists (design 0001, step 2).
    let telemetry = ulna_telemetry::init(&Config {
        service_name: "ulna".into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        otlp_endpoint: std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok(),
        log_filter: std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
    })?;

    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tracing::info!("started");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("stopping");

    let errors =
        tokio::task::spawn_blocking(|| telemetry.shutdown(TELEMETRY_SHUTDOWN_TIMEOUT)).await?;
    for error in errors {
        eprintln!("telemetry shutdown: {error}");
    }
    Ok(())
}
