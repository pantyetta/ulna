//! OpenTelemetry setup. The rest emits through `tracing` only, so that
//! OpenTelemetry upgrades stay contained here.

mod metrics;
mod otlp;
mod process;
mod queries;
pub mod trace;

use std::{io::IsTerminal, time::Duration};

use opentelemetry::{global, metrics::MeterProvider as _, trace::TracerProvider as _};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::ExporterBuildError;
use opentelemetry_sdk::error::OTelSdkError;
use tracing_subscriber::{
    EnvFilter, Layer,
    filter::{FilterExt, ParseError, filter_fn},
    layer::SubscriberExt,
    util::{SubscriberInitExt, TryInitError},
};

pub use self::metrics::{HttpMetrics, LoginMetrics};
use self::{
    otlp::{Providers, is_exporter_target, is_exposed},
    queries::Queries,
};

#[derive(Debug, Clone)]
pub struct Config {
    /// OTLP/gRPC, such as `http://localhost:4317`. `None` logs to standard
    /// error only.
    pub otlp_endpoint: Option<String>,
    /// `tracing` filter directives, for example `info,ulna_admin=debug`.
    pub log_filter: String,
}

#[derive(Debug, thiserror::Error)]
pub enum InitError {
    #[error("invalid log filter: {0}")]
    Filter(#[from] ParseError),
    #[error("cannot create OTLP exporter: {0}")]
    Exporter(#[from] ExporterBuildError),
    #[error("telemetry is already initialised: {0}")]
    AlreadyInitialised(#[from] TryInitError),
}

/// Checks `tracing` filter directives without applying them.
pub fn validate_log_filter(directives: &str) -> Result<(), ParseError> {
    EnvFilter::try_new(directives).map(drop)
}

/// Keeps the exporters alive.
#[must_use]
pub struct Telemetry(Option<Providers>);

/// Must be called inside a Tokio runtime when an OTLP endpoint is set. An
/// unreachable endpoint is not an error: exports happen in the background.
pub fn init(config: &Config) -> Result<Telemetry, InitError> {
    let filter = EnvFilter::try_new(&config.log_filter)?;
    let endpoint = config.otlp_endpoint.as_deref();
    let providers = endpoint.map(Providers::new).transpose()?;

    // The filter applies to logs only: quieter logs must not lose traces.
    let stderr = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .with_filter(filter.clone());
    let logs = providers.as_ref().map(|p| {
        let own = filter_fn(|meta| !is_exporter_target(meta.target()));
        OpenTelemetryTracingBridge::new(&p.logger).with_filter(filter.and(own))
    });
    let traces = providers.as_ref().map(|p| {
        tracing_opentelemetry::layer()
            .with_tracer(p.tracer.tracer("ulna-admin"))
            .with_filter(filter_fn(|meta| {
                *meta.level() <= tracing::Level::INFO && !is_exporter_target(meta.target())
            }))
    });
    let meter = providers.as_ref().map(|p| p.meter.meter("ulna-admin"));
    let queries = meter
        .as_ref()
        .map(|meter| Queries::new(meter).with_filter(filter_fn(Queries::measures)));
    if let Some(meter) = &meter {
        process::observe(meter);
    }
    tracing_subscriber::registry()
        .with(stderr)
        .with(logs)
        .with(traces)
        .with(queries)
        .try_init()?;

    if endpoint.is_some_and(is_exposed) {
        tracing::warn!("telemetry crosses the network in cleartext; use https for otlp_endpoint");
    }
    if let Some(p) = &providers {
        global::set_tracer_provider(p.tracer.clone());
        global::set_meter_provider(p.meter.clone());
    }
    Ok(Telemetry(providers))
}

impl Telemetry {
    /// Sends what is still queued, waiting up to `timeout` for each of the
    /// three signals. Blocks: from async code, use `spawn_blocking`.
    pub fn shutdown(self, timeout: Duration) -> Vec<OTelSdkError> {
        let Some(p) = self.0 else {
            return Vec::new();
        };
        [
            p.tracer.shutdown_with_timeout(timeout),
            p.meter.shutdown_with_timeout(timeout),
            p.logger.shutdown_with_timeout(timeout),
        ]
        .into_iter()
        .filter_map(Result::err)
        .collect()
    }
}
