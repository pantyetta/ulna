//! Puts the routes together. Each module below has the paths of one thing.

mod actions;
mod connections;
mod health;
mod login;
mod recorded;
mod resources;

use std::sync::Arc;

use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, Uri},
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
    routing::get,
};

use crate::{
    app::App,
    error::ApiError,
    middleware::{authenticate, observe, protect, same_origin},
};

const MAX_BODY_LEN: usize = 64 * 1024;

pub fn router(app: Arc<App>) -> Router {
    let with = || Arc::clone(&app);
    let protected = Router::new()
        .merge(login::protected_routes())
        .merge(resources::routes())
        .merge(connections::routes())
        .merge(actions::routes())
        .route("/api/{*unknown}", get(|| async { ApiError::NotFound }))
        .method_not_allowed_fallback(|| async { ApiError::MethodNotAllowed })
        .layer(from_fn_with_state(with(), authenticate));
    let api = Router::new()
        .merge(login::public_routes())
        .merge(protected)
        .layer(DefaultBodyLimit::max(MAX_BODY_LEN))
        .layer(from_fn_with_state(with(), same_origin))
        .layer(from_fn_with_state(with(), observe));
    Router::new()
        .merge(api)
        .merge(health::routes())
        .fallback(get(page))
        .layer(from_fn_with_state(with(), protect))
        .with_state(app)
}

async fn page(State(app): State<Arc<App>>, uri: Uri, headers: HeaderMap) -> Response {
    match &app.web {
        Some(web) => web.answer(uri.path(), &headers),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
