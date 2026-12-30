//! Lets only administrators through.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tracing::Span;

use crate::{
    actor::{Actor, Address},
    app::App,
    error::ApiError,
};

/// Before anything else, so that strangers learn nothing about the paths.
pub async fn authenticate(
    State(app): State<Arc<App>>,
    Address(address): Address,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = app.cookie.find(request.headers()) else {
        return ApiError::Unauthorized.into_response();
    };
    match app.store.who_is(token).await {
        Ok(Some(administrator)) => {
            Span::current().record("enduser.id", &administrator);
            request.extensions_mut().insert(Actor {
                administrator,
                address,
            });
            next.run(request).await
        }
        Ok(None) => ApiError::Unauthorized.into_response(),
        Err(error) => ApiError::from(error).into_response(),
    }
}
