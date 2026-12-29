//! OpenTelemetry setup. Other crates emit through `tracing` only, so that
//! OpenTelemetry upgrades stay contained here.

pub mod metrics;
pub mod names;
pub mod trace;

use std::{io::IsTerminal, time::Duration};

use opentelemetry::{KeyValue, global, trace::TracerProvider as _};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{
    ExporterBuildError, LogExporter, MetricExporter, SpanExporter, WithExportConfig,
};
use opentelemetry_sdk::{
    Resource, error::OTelSdkError, logs::SdkLoggerProvider, metrics::SdkMeterProvider,
    trace::SdkTracerProvider,
};
use tracing_subscriber::{
    EnvFilter, Layer,
    filter::FilterExt,
    filter::ParseError,
    filter::filter_fn,
    layer::SubscriberExt,
    reload,
    util::{SubscriberInitExt, TryInitError},
};

const EXPORT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Config {
    pub service_name: String,
    pub service_version: String,
    /// OTLP/gRPC endpoint such as `http://localhost:4317`. `None` logs to
    /// standard error only.
    pub otlp_endpoint: Option<String>,
    /// `tracing` filter directives, for example `info,ulna_eap=debug`.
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

/// Keeps the exporters alive. Call [`Telemetry::shutdown`] before exiting, or
/// whatever is still queued is lost.
#[must_use]
pub struct Telemetry {
    providers: Option<Providers>,
    /// One per log output; each has its own handle type.
    set_filter: Vec<SetFilter>,
}

type SetFilter = Box<dyn Fn(EnvFilter) -> Result<(), reload::Error> + Send + Sync>;

/// Checks `tracing` filter directives without applying them.
pub fn validate_log_filter(directives: &str) -> Result<(), ParseError> {
    EnvFilter::try_new(directives).map(drop)
}

#[derive(Debug, thiserror::Error)]
pub enum FilterError {
    #[error("invalid log filter: {0}")]
    Parse(#[from] ParseError),
    #[error("cannot replace the log filter: {0}")]
    Replace(#[from] reload::Error),
}

struct Providers {
    tracer: SdkTracerProvider,
    meter: SdkMeterProvider,
    logger: SdkLoggerProvider,
}

/// Installs the global subscriber and exporters.
///
/// Must be called inside a Tokio runtime when an OTLP endpoint is set. An
/// unreachable endpoint is not an error: exports happen in the background and
/// are dropped when they fail.
pub fn init(config: &Config) -> Result<Telemetry, InitError> {
    let filter = EnvFilter::try_new(&config.log_filter)?;
    let providers = config
        .otlp_endpoint
        .as_deref()
        .map(|endpoint| Providers::new(config, endpoint))
        .transpose()?;

    // The filter applies to logs only: quieter logs must not lose traces.
    let (stderr_filter, stderr_handle) = reload::Layer::new(filter.clone());
    let (otlp_filter, otlp_handle) = reload::Layer::new(filter);
    let stderr = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .with_filter(stderr_filter);
    let logs = providers.as_ref().map(|p| {
        OpenTelemetryTracingBridge::new(&p.logger)
            .with_filter(otlp_filter.and(filter_fn(|meta| !is_exporter_target(meta.target()))))
    });
    let traces = providers.as_ref().map(|p| {
        tracing_opentelemetry::layer()
            .with_tracer(p.tracer.tracer("ulna"))
            .with_filter(filter_fn(|meta| {
                *meta.level() <= tracing::Level::INFO && !is_exporter_target(meta.target())
            }))
    });
    tracing_subscriber::registry()
        .with(stderr)
        .with(logs)
        .with(traces)
        .try_init()?;

    let mut set_filter: Vec<SetFilter> = vec![Box::new(move |f| stderr_handle.reload(f))];
    if providers.is_some() {
        set_filter.push(Box::new(move |f| otlp_handle.reload(f)));
    }
    if let Some(p) = &providers {
        global::set_tracer_provider(p.tracer.clone());
        global::set_meter_provider(p.meter.clone());
    }
    Ok(Telemetry {
        providers,
        set_filter,
    })
}

/// Exporting the exporter's own events would create an endless loop. They
/// still reach standard error.
fn is_exporter_target(target: &str) -> bool {
    let krate = target.split("::").next().unwrap_or(target);
    krate.starts_with("opentelemetry")
        || matches!(krate, "tonic" | "h2" | "hyper" | "hyper_util" | "tower")
}

impl Providers {
    fn new(config: &Config, endpoint: &str) -> Result<Self, ExporterBuildError> {
        let resource = Resource::builder()
            .with_service_name(config.service_name.clone())
            .with_attribute(KeyValue::new(
                "service.version",
                config.service_version.clone(),
            ))
            .build();
        let spans = SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_timeout(EXPORT_TIMEOUT)
            .build()?;
        let metrics = MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_timeout(EXPORT_TIMEOUT)
            .build()?;
        let logs = LogExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_timeout(EXPORT_TIMEOUT)
            .build()?;
        Ok(Self {
            tracer: SdkTracerProvider::builder()
                .with_resource(resource.clone())
                .with_batch_exporter(spans)
                .build(),
            meter: SdkMeterProvider::builder()
                .with_resource(resource.clone())
                .with_periodic_exporter(metrics)
                .build(),
            logger: SdkLoggerProvider::builder()
                .with_resource(resource)
                .with_batch_exporter(logs)
                .build(),
        })
    }
}

impl Telemetry {
    /// Changes what is logged, without a restart.
    pub fn set_log_filter(&self, directives: &str) -> Result<(), FilterError> {
        let filter = EnvFilter::try_new(directives)?;
        for set in &self.set_filter {
            set(filter.clone())?;
        }
        Ok(())
    }

    /// Flushes and stops the exporters, waiting up to `timeout` for each of
    /// the three signals. Blocks: from async code, use `spawn_blocking`.
    pub fn shutdown(self, timeout: Duration) -> Vec<OTelSdkError> {
        let Some(p) = self.providers else {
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
