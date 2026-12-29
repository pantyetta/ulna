//! Metric instruments, so that callers need no OpenTelemetry dependency.

use opentelemetry::{KeyValue, global, metrics::Counter};

use crate::names::metric;

/// Create after [`crate::init`]: instruments made earlier record nothing.
#[derive(Debug, Clone)]
pub struct Metrics {
    config_reloads: Counter<u64>,
}

impl Metrics {
    #[must_use]
    pub fn new() -> Self {
        let meter = global::meter("ulna");
        Self {
            config_reloads: meter
                .u64_counter(metric::CONFIG_RELOADS)
                .with_description("Configuration reload attempts")
                .build(),
        }
    }

    pub fn config_reloaded(&self, success: bool) {
        let result = if success { "success" } else { "failure" };
        self.config_reloads
            .add(1, &[KeyValue::new("result", result)]);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
