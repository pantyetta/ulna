//! For the management API.

use std::time::Duration;

use opentelemetry::{KeyValue, global, metrics::Histogram};

use super::DURATION_BOUNDARIES;
use crate::names::metric;

/// Create after [`crate::init`], like [`super::Metrics`].
#[derive(Debug, Clone)]
pub struct HttpMetrics {
    scheme: &'static str,
    request_duration: Histogram<f64>,
}

impl HttpMetrics {
    /// The scheme is `http` or `https`.
    #[must_use]
    pub fn new(scheme: &'static str) -> Self {
        let request_duration = global::meter("ulna")
            .f64_histogram(metric::HTTP_REQUEST_DURATION)
            .with_description("Duration of HTTP server requests")
            .with_unit("s")
            .with_boundaries(DURATION_BOUNDARIES.to_vec())
            .build();
        Self {
            scheme,
            request_duration,
        }
    }

    /// The route is a pattern such as `/v1/users/{name}`, never the path
    /// itself; `None` if there is no such path.
    pub fn request(&self, method: &'static str, route: Option<&str>, status: u16, took: Duration) {
        let mut attributes = vec![
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.response.status_code", i64::from(status)),
            KeyValue::new("url.scheme", self.scheme),
        ];
        if let Some(route) = route {
            attributes.push(KeyValue::new("http.route", route.to_owned()));
        }
        if status >= 500 {
            attributes.push(KeyValue::new("error.type", status.to_string()));
        }
        self.request_duration
            .record(took.as_secs_f64(), &attributes);
    }
}
