//! Sending telemetry to a collector over OTLP.

use std::time::Duration;

use opentelemetry::{Key, KeyValue};
use opentelemetry_otlp::{
    ExporterBuildError, LogExporter, MetricExporter, SpanExporter, WithExportConfig,
    WithTonicConfig,
};
use opentelemetry_sdk::{
    Resource,
    logs::SdkLoggerProvider,
    metrics::{Instrument, SdkMeterProvider, Stream},
    trace::{IdGenerator, RandomIdGenerator, SdkTracerProvider},
};
use tonic::transport::{ClientTlsConfig, Uri};

use crate::{Config, metrics::BY_CLIENT};

/// For tens of thousands of clients with a few series each. Beyond the limit,
/// the SDK adds up everything in one series without labels. Memory is only used
/// for the series that exist.
const MAX_SERIES_BY_CLIENT: usize = 100_000;
const EXPORT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Providers {
    pub tracer: SdkTracerProvider,
    pub meter: SdkMeterProvider,
    pub logger: SdkLoggerProvider,
}

impl Providers {
    pub fn new(config: &Config, endpoint: &str) -> Result<Self, ExporterBuildError> {
        let resource = Resource::builder()
            .with_service_name(config.service_name.clone())
            .with_attribute(KeyValue::new(
                "service.version",
                config.service_version.clone(),
            ))
            .with_attributes(instance())
            .build();
        let spans = SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_tls_config(tls())
            .with_timeout(EXPORT_TIMEOUT)
            .build()?;
        let metrics = MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_tls_config(tls())
            .with_timeout(EXPORT_TIMEOUT)
            .build()?;
        let logs = LogExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_tls_config(tls())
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
                .with_view(room_for_clients)
                .build(),
            logger: SdkLoggerProvider::builder()
                .with_resource(resource)
                .with_batch_exporter(logs)
                .build(),
        })
    }
}

/// The default limit is 2000 series.
fn room_for_clients(instrument: &Instrument) -> Option<Stream> {
    let limit = BY_CLIENT
        .contains(&instrument.name())
        .then_some(MAX_SERIES_BY_CLIENT)?;
    Stream::builder().with_cardinality_limit(limit).build().ok()
}

/// Tells this process from others of the same service. Without it, their metrics
/// would be taken for one and the same. `OTEL_RESOURCE_ATTRIBUTES` may name it.
fn instance() -> Option<KeyValue> {
    const INSTANCE: Key = Key::from_static_str("service.instance.id");
    let is_named = Resource::builder().build().get(&INSTANCE).is_some();
    (!is_named).then(|| {
        KeyValue::new(
            INSTANCE,
            RandomIdGenerator::default().new_trace_id().to_string(),
        )
    })
}

/// For `https` only. Trusts what the system trusts, or `SSL_CERT_FILE`.
fn tls() -> ClientTlsConfig {
    ClientTlsConfig::new().with_native_roots()
}

/// Whether others on the network could read the telemetry.
pub(crate) fn is_exposed(endpoint: &str) -> bool {
    let Ok(uri) = endpoint.parse::<Uri>() else {
        return false;
    };
    let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
    let is_local = host == "localhost"
        || (host.parse::<std::net::IpAddr>()).is_ok_and(|address| address.is_loopback());
    uri.scheme_str() == Some("http") && !is_local
}

/// Exporting the exporter's own events would create an endless loop. They
/// still reach standard error.
pub(crate) fn is_exporter_target(target: &str) -> bool {
    let krate = target.split("::").next().unwrap_or(target);
    krate.starts_with("opentelemetry")
        || matches!(krate, "tonic" | "h2" | "hyper" | "hyper_util" | "tower")
}

#[cfg(test)]
mod tests {
    use super::is_exposed;

    #[test]
    fn only_tls_or_the_same_host_is_safe() {
        for (endpoint, exposed) in [
            ("http://collector.example:4317", true),
            ("http://192.0.2.1:4317", true),
            ("https://collector.example:4317", false),
            ("http://localhost:4317", false),
            ("http://127.0.0.1:4317", false),
            ("http://[::1]:4317", false),
        ] {
            assert_eq!(is_exposed(endpoint), exposed, "{endpoint}");
        }
    }
}
