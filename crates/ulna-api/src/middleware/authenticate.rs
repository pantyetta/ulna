//! Lets only programs with a token through.

use std::sync::Arc;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
};

use tracing::Span;

use crate::{
    actor::{Actor, Peer},
    app::App,
    error::ApiError,
};

/// Before anything else, so that strangers learn nothing about the paths.
pub async fn authenticate(
    State(app): State<Arc<App>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| bearer(value.as_bytes()))
        .and_then(|token| app.tokens.find(token));
    let Some(token) = token else {
        tracing::warn!(%peer, "refused a request without a valid token");
        return ApiError::Unauthorized.into_response();
    };
    // The name of the token, never the token.
    Span::current().record("ulna.api.token.name", &*token);
    request.extensions_mut().insert(Actor { token, peer });
    next.run(request).await
}

/// RFC 6750 section 2.1; the scheme is not case-sensitive (RFC 9110).
fn bearer(value: &[u8]) -> Option<&[u8]> {
    let (scheme, token) = value.split_at_checked(b"Bearer ".len())?;
    scheme
        .eq_ignore_ascii_case(b"Bearer ")
        .then(|| token.trim_ascii())
}
