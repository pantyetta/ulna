//! Labels need a bounded set of values: never names or addresses.

use std::time::Duration;

use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Histogram},
};

/// Seconds, as the semantic conventions advise. The SDK defaults are meant for
/// milliseconds.
const BOUNDARIES: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

pub struct HttpMetrics {
    duration: Histogram<f64>,
}

impl HttpMetrics {
    /// Create after [`super::init`]: instruments made earlier record nothing.
    pub fn new() -> Self {
        let duration = global::meter("ulna-admin")
            .f64_histogram("http.server.request.duration")
            .with_description("Duration of HTTP server requests")
            .with_unit("s")
            .with_boundaries(BOUNDARIES.to_vec())
            .build();
        Self { duration }
    }

    /// The route is a pattern such as `/api/users/{name}`, never the path.
    pub fn request(&self, method: &'static str, route: Option<&str>, status: u16, took: Duration) {
        let mut attributes = vec![
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.response.status_code", i64::from(status)),
        ];
        if let Some(route) = route {
            attributes.push(KeyValue::new("http.route", route.to_owned()));
        }
        if status >= 500 {
            attributes.push(KeyValue::new("error.type", status.to_string()));
        }
        self.duration.record(took.as_secs_f64(), &attributes);
    }
}

/// Administrators who log in, or try to.
pub struct LoginMetrics(Counter<u64>);

impl LoginMetrics {
    /// Create after [`super::init`], too.
    pub fn new() -> Self {
        let logins = global::meter("ulna-admin")
            .u64_counter("ulna_admin.logins")
            .with_description("Attempts of administrators to log in")
            .build();
        Self(logins)
    }

    /// `accepted`, `wrong` or `too_many`.
    pub fn attempt(&self, result: &'static str) {
        self.0.add(1, &[KeyValue::new("result", result)]);
    }
}
