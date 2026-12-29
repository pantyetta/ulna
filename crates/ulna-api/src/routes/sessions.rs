//! `/v1/sessions`: who was connected. Only ulna writes these.

use std::sync::Arc;

use axum::{
    Router,
    extract::{Query, State},
    http::StatusCode,
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};
use ulna_auth::MacAddress;
use ulna_database::admin::{SessionEntry, SessionFilter};

use crate::{
    app::App,
    error::ApiError,
    request::{DEFAULT_LIMIT, Key, MAX_LIMIT},
    response::{self, reply},
};

#[derive(Serialize)]
struct Session {
    id: i64,
    client: String,
    nas: String,
    session_id: String,
    multi_session_id: Option<String>,
    user_name: Option<String>,
    calling_station: Option<String>,
    called_station: Option<String>,
    nas_port: Option<String>,
    framed_ip: Option<String>,
    started_at: String,
    updated_at: String,
    stopped_at: Option<String>,
    duration_seconds: Option<i64>,
    input_octets: Option<i64>,
    output_octets: Option<i64>,
    input_packets: Option<i64>,
    output_packets: Option<i64>,
    terminate_cause: Option<String>,
}

impl From<SessionEntry> for Session {
    fn from(entry: SessionEntry) -> Self {
        Self {
            id: entry.id,
            client: entry.client,
            nas: entry.nas,
            session_id: entry.session_id,
            multi_session_id: entry.multi_session_id,
            user_name: entry.user_name,
            calling_station: entry.calling_station,
            called_station: entry.called_station,
            nas_port: entry.nas_port,
            framed_ip: entry.framed_ip,
            started_at: entry.started_at,
            updated_at: entry.updated_at,
            stopped_at: entry.stopped_at,
            duration_seconds: entry.duration_seconds,
            input_octets: entry.input_octets,
            output_octets: entry.output_octets,
            input_packets: entry.input_packets,
            output_packets: entry.output_packets,
            terminate_cause: entry.terminate_cause,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    user: Option<String>,
    mac: Option<String>,
    client: Option<String>,
    active: Option<bool>,
    after: Option<i64>,
    limit: Option<i64>,
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/sessions", get(list))
        .route("/v1/sessions/{id}", get(read))
}

async fn list(
    State(app): State<Arc<App>>,
    search: Result<Query<Search>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let invalid = || {
        ApiError::InvalidRequest(format!(
            "the query may have `user`, `mac`, `client`, `active`, `after`, \
             and `limit` from 1 to {MAX_LIMIT}"
        ))
    };
    let Query(search) = search.map_err(|_| invalid())?;
    let limit = search.limit.unwrap_or(DEFAULT_LIMIT);
    let has_nul = |text: &Option<String>| text.as_ref().is_some_and(|t| t.contains('\0'));
    if !(1..=MAX_LIMIT).contains(&limit) || has_nul(&search.user) || has_nul(&search.client) {
        return Err(invalid());
    }
    let mac = search.mac.map(|mac| {
        let mac = MacAddress::parse(mac.as_bytes());
        mac.ok_or(ApiError::InvalidValue("this is not a MAC address"))
    });
    let filter = SessionFilter {
        user: search.user,
        mac: mac.transpose()?.map(|mac| mac.to_string()),
        client: search.client,
        active: search.active,
    };
    let entries = async |limit| {
        let sessions = app.database.list_sessions(&filter, search.after, limit);
        sessions.await
    };
    response::list(limit, entries, |s| s.id.to_string(), Session::from).await
}

async fn read(State(app): State<Arc<App>>, Key(id): Key) -> Result<Response, ApiError> {
    let id = id.parse().map_err(|_| ApiError::NotFound)?;
    let entry = app.database.get_session(id).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    Ok(reply(StatusCode::OK, &Session::from(entry)))
}
