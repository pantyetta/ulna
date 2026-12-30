//! One span and one measurement for each request of the API.

use std::{sync::Arc, time::Instant};

use axum::{
    extract::{MatchedPath, Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use tracing::{Instrument, field};

use crate::{actor::Address, app::App, telemetry::trace};

/// Shows the pattern of the path, not the names in it.
pub async fn observe(
    State(app): State<Arc<App>>,
    Address(address): Address,
    request: Request,
    next: Next,
) -> Response {
    let route = request.extensions().get::<MatchedPath>().cloned();
    let route = route.as_ref().map(MatchedPath::as_str);
    let started = Instant::now();
    let method = known(request.method());
    let span = tracing::info_span!(
        "http.server.request",
        otel.name = %format_args!("{method} {}", route.unwrap_or("(unknown path)")),
        otel.kind = "server",
        otel.status_code = field::Empty,
        http.request.method = method,
        http.route = route,
        http.response.status_code = field::Empty,
        client.address = address,
        enduser.id = field::Empty,
    );
    trace::adopt(&span, request.headers());
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status();
    // Signed, because unsigned numbers arrive as text.
    span.record("http.response.status_code", i64::from(status.as_u16()));
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    let took = started.elapsed();
    span.in_scope(|| tracing::debug!(took_ms = took.as_millis(), "answered"));
    app.metrics.request(method, route, status.as_u16(), took);
    response
}

/// Anyone can make up a method, but metrics need a bounded set of them.
fn known(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        _ => "_OTHER",
    }
}
