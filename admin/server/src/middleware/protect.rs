//! Against other sites that use the browser of an administrator.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{app::App, error::ApiError};

/// Changes have to come from our own pages. Browsers always say where a
/// request that is not a plain GET comes from, and pages cannot forge it.
pub async fn same_origin(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let origin = request.headers().get(header::ORIGIN);
    let ours = origin.is_some_and(|origin| origin.as_bytes() == app.origin.as_bytes());
    if !request.method().is_safe() && !ours {
        tracing::warn!(?origin, "refused a change from another origin");
        return ApiError::WrongOrigin.into_response();
    }
    next.run(request).await
}

/// The rest of the policy is in index.html, which knows its own script.
const HEADERS: [(HeaderName, &str); 3] = [
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "same-origin"),
    (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
];

pub async fn protect(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if app.origin.starts_with("https:") {
        let value = HeaderValue::from_static("max-age=31536000");
        headers.insert(header::STRICT_TRANSPORT_SECURITY, value);
    }
    // Answers of the API have names of people in them.
    let caching = headers.entry(header::CACHE_CONTROL);
    caching.or_insert(HeaderValue::from_static("no-store"));
    response
}
