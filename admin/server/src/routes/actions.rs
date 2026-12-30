//! Who did what.

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use serde::Deserialize;
use serde_json::json;

use crate::{
    app::App,
    error::{ApiError, reply},
    request::Parameters,
};

const LIMIT: usize = 100;

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/actions", get(list))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    administrator: Option<String>,
    after: Option<i64>,
}

async fn list(
    State(app): State<Arc<App>>,
    Parameters(filter): Parameters<Filter>,
) -> Result<Response, ApiError> {
    let administrator = filter.administrator.as_deref();
    if administrator.is_some_and(|name| name.contains('\0')) {
        return Err(ApiError::InvalidRequest("the query is not valid"));
    }
    // One more, to see whether there are any.
    let limit = LIMIT as i64 + 1;
    let mut items = app
        .store
        .actions(administrator, filter.after, limit)
        .await?;
    let more = items.len() > LIMIT;
    items.truncate(LIMIT);
    let next = items.last().filter(|_| more).map(|a| a.id.to_string());
    Ok(reply(
        StatusCode::OK,
        &json!({ "items": items, "next": next }),
    ))
}
