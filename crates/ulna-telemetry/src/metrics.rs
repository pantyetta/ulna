//! Metric instruments, so that callers need no OpenTelemetry dependency.
//!
//! `client` is always a configured name, never something a peer chose.

mod http;

use std::time::Duration;

use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Gauge, Histogram, UpDownCounter},
};

pub use self::http::HttpMetrics;
use crate::names::metric;

/// Seconds. The SDK defaults are meant for milliseconds.
const DURATION_BOUNDARIES: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0,
];

/// Create after [`crate::init`]: instruments made earlier record nothing.
#[derive(Debug, Clone)]
pub struct Metrics {
    config_reloads: Counter<u64>,
    requests: Counter<u64>,
    responses: Counter<u64>,
    discards: Counter<u64>,
    duplicates: Counter<u64>,
    inflight: UpDownCounter<i64>,
    ready: Gauge<u64>,
    request_duration: Histogram<f64>,
    auth_duration: Histogram<f64>,
    eap_sessions: UpDownCounter<i64>,
    accounting_records: Counter<u64>,
    accounting_ready: Gauge<u64>,
    radsec_connections: UpDownCounter<i64>,
    radsec_handshakes: Counter<u64>,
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
            requests: meter
                .u64_counter(metric::SERVER_REQUESTS)
                .with_description("Packets received from configured clients")
                .build(),
            responses: meter
                .u64_counter(metric::SERVER_RESPONSES)
                .with_description("Replies sent, not counting retransmissions")
                .build(),
            discards: meter
                .u64_counter(metric::SERVER_DISCARDS)
                .with_description("Packets silently discarded")
                .build(),
            duplicates: meter
                .u64_counter(metric::SERVER_DUPLICATES)
                .with_description("Retransmitted requests")
                .build(),
            inflight: meter
                .i64_up_down_counter(metric::SERVER_INFLIGHT)
                .with_description("Requests being processed")
                .build(),
            ready: meter
                .u64_gauge(metric::SERVER_READY)
                .with_description("1 if the server can authenticate, otherwise 0")
                .build(),
            eap_sessions: meter
                .i64_up_down_counter(metric::EAP_SESSIONS)
                .with_description("EAP conversations waiting for the peer")
                .build(),
            accounting_records: meter
                .u64_counter(metric::ACCOUNTING_RECORDS)
                .with_description("Reports of clients about connections that were stored")
                .build(),
            accounting_ready: meter
                .u64_gauge(metric::ACCOUNTING_READY)
                .with_description("1 if the server can store reports, otherwise 0")
                .build(),
            radsec_connections: meter
                .i64_up_down_counter(metric::RADSEC_CONNECTIONS)
                .with_description("Open RadSec connections")
                .build(),
            radsec_handshakes: meter
                .u64_counter(metric::RADSEC_HANDSHAKES)
                .with_description("Attempts to open a RadSec connection")
                .build(),
            auth_duration: meter
                .f64_histogram(metric::AUTH_DURATION)
                .with_description("Time from the first request of an authentication to its result")
                .with_unit("s")
                .with_boundaries(DURATION_BOUNDARIES.to_vec())
                .build(),
            request_duration: meter
                .f64_histogram(metric::SERVER_REQUEST_DURATION)
                .with_description("Time from receiving a request to sending its reply")
                .with_unit("s")
                .with_boundaries(DURATION_BOUNDARIES.to_vec())
                .build(),
        }
    }

    pub fn config_reloaded(&self, success: bool) {
        let result = if success { "success" } else { "failure" };
        self.config_reloads
            .add(1, &[KeyValue::new("result", result)]);
    }

    pub fn request(&self, client: &str, code: &'static str) {
        self.requests
            .add(1, &[label("client", client), KeyValue::new("code", code)]);
    }

    pub fn response(&self, client: &str, code: &'static str, method: &'static str, took: Duration) {
        let code = KeyValue::new("code", code);
        let method = KeyValue::new("method", method);
        self.request_duration
            .record(took.as_secs_f64(), &[code.clone(), method.clone()]);
        self.responses
            .add(1, &[label("client", client), code, method]);
    }

    pub fn authentication(&self, method: &'static str, result: &'static str, took: Duration) {
        self.auth_duration.record(
            took.as_secs_f64(),
            &[
                KeyValue::new("method", method),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn discard(&self, client: &str, reason: &'static str) {
        self.discards.add(
            1,
            &[label("client", client), KeyValue::new("reason", reason)],
        );
    }

    pub fn duplicate(&self, client: &str, action: &'static str) {
        self.duplicates.add(
            1,
            &[label("client", client), KeyValue::new("action", action)],
        );
    }

    pub fn eap_sessions(&self, change: i64) {
        self.eap_sessions.add(change, &[]);
    }

    pub fn accounting_record(&self, client: &str, status: &'static str) {
        self.accounting_records.add(
            1,
            &[label("client", client), KeyValue::new("status", status)],
        );
    }

    pub fn accounting_ready(&self, ready: bool) {
        self.accounting_ready.record(ready.into(), &[]);
    }

    pub fn radsec_connections(&self, change: i64) {
        self.radsec_connections.add(change, &[]);
    }

    pub fn radsec_handshake(&self, result: &'static str) {
        self.radsec_handshakes
            .add(1, &[KeyValue::new("result", result)]);
    }

    pub fn ready(&self, ready: bool) {
        self.ready.record(ready.into(), &[]);
    }

    pub fn inflight(&self, change: i64) {
        self.inflight.add(change, &[]);
    }
}

fn label(key: &'static str, value: &str) -> KeyValue {
    KeyValue::new(key, value.to_owned())
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
