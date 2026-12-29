//! Puts the routes together. Each module below has the paths of one thing.

mod clients;
mod devices;
mod health;
mod openapi;
mod radsec_clients;
mod sessions;
mod users;

use std::sync::Arc;

use axum::{Router, extract::DefaultBodyLimit, middleware::from_fn_with_state};

use crate::{
    app::App,
    error::ApiError,
    middleware::{authenticate, observe},
};

const MAX_BODY_LEN: usize = 64 * 1024;

pub fn router(app: Arc<App>) -> Router {
    let public = Router::new()
        .merge(health::routes())
        .merge(openapi::routes());
    // Strangers do not even learn which paths there are.
    let protected = Router::new()
        .merge(users::routes())
        .merge(devices::routes())
        .merge(clients::routes())
        .merge(radsec_clients::routes())
        .merge(sessions::routes())
        .fallback(|| async { ApiError::NotFound })
        .method_not_allowed_fallback(|| async { ApiError::MethodNotAllowed })
        .layer(DefaultBodyLimit::max(MAX_BODY_LEN))
        .layer(from_fn_with_state(Arc::clone(&app), authenticate));
    public
        .merge(protected)
        .layer(from_fn_with_state(Arc::clone(&app), observe))
        .with_state(app)
}

#[cfg(test)]
mod tests;
