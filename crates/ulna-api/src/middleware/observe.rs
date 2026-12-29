//! One span and one measurement for each request.

use std::{sync::Arc, time::Instant};

use axum::{
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use tracing::{Instrument, field};
use ulna_telemetry::{names, trace::TraceParent};

use crate::{actor::Peer, app::App};

/// Shows the pattern of the path, not the names in it.
pub async fn observe(
    State(app): State<Arc<App>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    request: Request,
    next: Next,
) -> Response {
    let route = request.extensions().get::<MatchedPath>().cloned();
    let route = route.as_ref().map(MatchedPath::as_str);
    // They come all the time and would bury the others.
    if matches!(route, Some("/live" | "/ready")) {
        return next.run(request).await;
    }
    let started = Instant::now();
    let method = known(request.method());
    let span = tracing::info_span!(
        names::span::HTTP_REQUEST,
        otel.name = %format_args!("{method} {}", route.unwrap_or("(unknown path)")),
        otel.kind = "server",
        otel.status_code = field::Empty,
        http.request.method = method,
        http.route = route,
        http.response.status_code = field::Empty,
        client.address = %peer.ip(),
        ulna.api.token.name = field::Empty,
    );
    let header = |name: &str| request.headers().get(name)?.to_str().ok();
    if let Some(caller) = TraceParent::from_headers(header) {
        caller.adopt(&span);
    }
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status();
    // Signed, because unsigned numbers arrive as text.
    span.record("http.response.status_code", i64::from(status.as_u16()));
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    app.metrics
        .request(method, route, status.as_u16(), started.elapsed());
    response
}

/// Anyone can make up a method, but metrics need a bounded set of them.
fn known(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::POST => "POST",
        Method::OPTIONS => "OPTIONS",
        _ => "_OTHER",
    }
}
