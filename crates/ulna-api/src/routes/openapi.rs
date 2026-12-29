//! `/v1/openapi.json`, the description of the API.

use std::sync::Arc;

use axum::{Router, http::header, response::IntoResponse, routing::get};

use crate::app::App;

pub const OPENAPI: &str = include_str!("openapi.json");

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/openapi.json", get(openapi))
}

async fn openapi() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], OPENAPI)
}
