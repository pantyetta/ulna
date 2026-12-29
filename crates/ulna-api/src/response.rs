//! The forms of successful replies.

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use ulna_database::admin::{AdminError, Put};

use crate::{actor::Actor, error::ApiError, request::Page};

pub fn reply(status: StatusCode, body: &impl Serialize) -> Response {
    match serde_json::to_vec(body) {
        Ok(body) => (status, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
struct List<T> {
    items: Vec<T>,
    /// The `after` of the next part.
    next: Option<String>,
}

/// Asks for one more than the limit, to see whether there are any.
pub async fn list<E, T: Serialize>(
    page: &Page,
    read: impl AsyncFnOnce(i64) -> Result<Vec<E>, AdminError>,
    name: impl Fn(&E) -> &String,
    view: impl Fn(E) -> T,
) -> Result<Response, ApiError> {
    let mut entries = read(page.limit + 1).await?;
    let more = entries.len() as i64 > page.limit;
    entries.truncate(page.limit as usize);
    let next = entries.last().filter(|_| more).map(|e| name(e).clone());
    let items = entries.into_iter().map(view).collect();
    Ok(reply(StatusCode::OK, &List { items, next }))
}

pub fn put<E, T: Serialize>(
    actor: &Actor,
    kind: &str,
    name: &str,
    result: Put<E>,
    view: impl Fn(E) -> T,
) -> Result<Response, ApiError> {
    let (status, action, entry) = match result {
        Put::Created(entry) => (StatusCode::CREATED, "create", entry),
        Put::Replaced(entry) => (StatusCode::OK, "replace", entry),
        Put::Kept => return Err(ApiError::AlreadyExists),
    };
    actor.did(action, kind, name);
    Ok(reply(status, &view(entry)))
}

pub fn deleted(actor: &Actor, kind: &str, name: &str, found: bool) -> Result<StatusCode, ApiError> {
    if !found {
        return Err(ApiError::NotFound);
    }
    actor.did("delete", kind, name);
    Ok(StatusCode::NO_CONTENT)
}
