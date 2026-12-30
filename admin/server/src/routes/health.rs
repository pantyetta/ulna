//! `/live` and `/ready`, for whatever watches over this service.

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use serde_json::json;

use crate::{app::App, error::reply, store::LATEST, ulna_api::Call};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/live", get(|| async { "ok\n" }))
        .route("/ready", get(ready))
}

async fn ready(State(app): State<Arc<App>>) -> Response {
    let ulna_api = app.ulna_api.call(Call::get("/ready".into()));
    let (version, ulna_api) = tokio::join!(app.store.version(), ulna_api);
    let database = match version {
        Ok(LATEST) => "ok",
        Ok(_) => "wrong_version",
        Err(_) => "unavailable",
    };
    let ulna_api = if ulna_api.is_ok() {
        "ok"
    } else {
        "unavailable"
    };
    let status = if (database, ulna_api) == ("ok", "ok") {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    reply(
        status,
        &json!({ "database": database, "ulna_api": ulna_api }),
    )
}
