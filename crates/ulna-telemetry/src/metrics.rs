//! Metric instruments, so that callers need no OpenTelemetry dependency.
//!
//! `client` is always a configured name, never something a peer chose. There may
//! be tens of thousands, so nothing else with many values goes with it. Logs
//! tell why something happened at one client.

mod http;
mod observed;
pub(crate) mod process;
pub(crate) mod steps;

use std::time::{Duration, SystemTime};

use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Gauge, Histogram, UpDownCounter},
};

pub use self::http::HttpMetrics;
use self::observed::Observed;
use crate::names::metric;

/// Seconds. The SDK defaults are meant for milliseconds.
const DURATION_BOUNDARIES: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0,
];

/// Those with the name of a client, which need room for all of them.
pub(crate) const BY_CLIENT: [&str; 5] = [
    metric::SERVER_REQUESTS,
    metric::SERVER_DISCARDS,
    metric::SERVER_DUPLICATES,
    metric::AUTH_RESULTS,
    metric::ACCOUNTING_SESSIONS,
];

/// Create after [`crate::init`]: instruments made earlier record nothing.
#[derive(Debug, Clone)]
pub struct Metrics {
    config_reloads: Counter<u64>,
    requests: Counter<u64>,
    discards: Counter<u64>,
    duplicates: Counter<u64>,
    inflight: UpDownCounter<i64>,
    ready: Gauge<u64>,
    request_duration: Histogram<f64>,
    auth_duration: Histogram<f64>,
    auth_results: Counter<u64>,
    auth_reasons: Counter<u64>,
    eap_sessions: UpDownCounter<i64>,
    accounting_records: Counter<u64>,
    accounting_ready: Observed,
    accounting_sessions: Observed,
    certificate_expiry: Observed,
    clients_count: Observed,
    clients_checked: Observed,
    database_connections: Observed,
    database_connections_max: Observed,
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
            accounting_ready: Observed::new(
                &meter,
                metric::ACCOUNTING_READY,
                "1 if the server can store reports, otherwise 0",
                "",
            ),
            accounting_sessions: Observed::new(
                &meter,
                metric::ACCOUNTING_SESSIONS,
                "Connections that last, as every server sees them",
                "",
            ),
            certificate_expiry: Observed::new(
                &meter,
                metric::CERTIFICATE_EXPIRY,
                "When a certificate or CRL in use ends, in seconds since 1970",
                "s",
            ),
            clients_count: Observed::new(
                &meter,
                metric::CLIENTS_COUNT,
                "Usable clients from the database",
                "",
            ),
            clients_checked: Observed::new(
                &meter,
                metric::CLIENTS_CHECKED,
                "When the clients were last known to be as in the database, in seconds since 1970",
                "s",
            ),
            database_connections: Observed::new(
                &meter,
                metric::DB_CONNECTIONS,
                "Open connections to the database",
                "",
            ),
            database_connections_max: Observed::new(
                &meter,
                metric::DB_CONNECTIONS_MAX,
                "Most connections to the database at once",
                "",
            ),
            radsec_connections: meter
                .i64_up_down_counter(metric::RADSEC_CONNECTIONS)
                .with_description("Open RadSec connections")
                .build(),
            radsec_handshakes: meter
                .u64_counter(metric::RADSEC_HANDSHAKES)
                .with_description("Attempts to open a RadSec connection")
                .build(),
            auth_results: meter
                .u64_counter(metric::AUTH_RESULTS)
                .with_description("Authentications that ended, by client")
                .build(),
            auth_reasons: meter
                .u64_counter(metric::AUTH_REASONS)
                .with_description("Authentications that ended, by method and reason")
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

    pub fn response(&self, code: &'static str, method: &'static str, took: Duration) {
        self.request_duration.record(
            took.as_secs_f64(),
            &[KeyValue::new("code", code), KeyValue::new("method", method)],
        );
    }

    pub fn authentication(
        &self,
        client: &str,
        method: &'static str,
        result: &'static str,
        reason: &'static str,
        took: Duration,
    ) {
        // Apart, because together they would be one series for each combination.
        self.auth_results.add(
            1,
            &[label("client", client), KeyValue::new("result", result)],
        );
        self.auth_reasons.add(
            1,
            &[
                KeyValue::new("method", method),
                KeyValue::new("result", result),
                KeyValue::new("reason", reason),
            ],
        );
        // Without the reason: a histogram is many series for each value.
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

    pub fn accounting_record(&self, status: &'static str) {
        self.accounting_records
            .add(1, &[KeyValue::new("status", status)]);
    }

    /// `None` if accounting is not configured.
    pub fn accounting_ready(&self, ready: Option<bool>) {
        self.accounting_ready
            .replace(ready.map(|ready| (ready.into(), Vec::new())));
    }

    /// Of all clients.
    pub fn accounting_sessions<'a>(&self, counts: impl IntoIterator<Item = (&'a str, i64)>) {
        let counts = counts.into_iter();
        self.accounting_sessions
            .replace(counts.map(|(client, count)| (count, vec![label("client", client)])));
    }

    /// All there are. `None` if none come from a database.
    pub fn clients_checked(&self, count: Option<usize>) {
        let count = count.map(|count| i64::try_from(count).unwrap_or(i64::MAX));
        let now = (SystemTime::now().duration_since(SystemTime::UNIX_EPOCH))
            .map_or(0, |since| since.as_secs().cast_signed());
        self.clients_count.replace(count.map(|n| (n, Vec::new())));
        self.clients_checked
            .replace(count.map(|_| (now, Vec::new())));
    }

    /// Of all files in use.
    pub fn certificate_expiries(&self, expiries: impl IntoIterator<Item = CertificateExpiry>) {
        self.certificate_expiry
            .replace(expiries.into_iter().map(|expiry| {
                let file = KeyValue::new("file", expiry.file);
                (expiry.at, vec![file, KeyValue::new("use", expiry.used_for)])
            }));
    }

    /// Of all pools.
    pub fn database_connections(&self, pools: &[DatabasePool]) {
        let name = |pool: &DatabasePool| KeyValue::new("db.client.connection.pool.name", pool.name);
        self.database_connections
            .replace(pools.iter().flat_map(|pool| {
                [("used", pool.used), ("idle", pool.idle)].map(|(state, count)| {
                    let state = KeyValue::new("db.client.connection.state", state);
                    (count.into(), vec![name(pool), state])
                })
            }));
        self.database_connections_max
            .replace(pools.iter().map(|pool| (pool.max.into(), vec![name(pool)])));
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

pub struct CertificateExpiry {
    /// What kind of file it is.
    pub file: &'static str,
    /// Which part of the server needs it.
    pub used_for: &'static str,
    /// In seconds since 1970.
    pub at: i64,
}

pub struct DatabasePool {
    /// What the connections are for.
    pub name: &'static str,
    pub used: u32,
    pub idle: u32,
    pub max: u32,
}

fn label(key: &'static str, value: &str) -> KeyValue {
    KeyValue::new(key, value.to_owned())
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
