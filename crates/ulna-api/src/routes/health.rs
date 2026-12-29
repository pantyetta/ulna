//! `/live` and `/ready`, for load balancers and container platforms.

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, routing::get};

use crate::app::App;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/live", get(|| async { "live\n" }))
        .route("/ready", get(ready))
}

/// The reason is in the log: whoever asks here is not authenticated.
async fn ready(State(app): State<Arc<App>>) -> (StatusCode, &'static str) {
    match app.database.probe_all().await {
        Ok(()) => (StatusCode::OK, "ready\n"),
        Err(error) => {
            tracing::error!(%error, "database not ready");
            (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
        }
    }
}
