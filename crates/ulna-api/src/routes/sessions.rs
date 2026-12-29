//! `/v1/sessions`: who was connected. Only ulna writes these. They are personal
//! data, so reading them is recorded, too.

use std::sync::Arc;

use axum::{
    Router,
    extract::{Query, State, rejection::QueryRejection},
    http::StatusCode,
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};
use ulna_auth::MacAddress;
use ulna_database::admin::{SessionEntry, SessionFilter, SessionOwner};

use crate::{
    actor::Actor,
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

/// Exactly one of them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    user: Option<String>,
    mac: Option<String>,
}

#[derive(Serialize)]
struct Deleted {
    deleted: u64,
}

const KIND: &str = "sessions";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/sessions", get(list).delete(remove))
        .route("/v1/sessions/{id}", get(read))
}

fn mac_address(text: &str) -> Result<MacAddress, ApiError> {
    MacAddress::parse(text.as_bytes()).ok_or(ApiError::InvalidValue("this is not a MAC address"))
}

async fn list(
    State(app): State<Arc<App>>,
    actor: Actor,
    search: Result<Query<Search>, QueryRejection>,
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
    let mac = search.mac.as_deref().map(mac_address).transpose()?;
    let filter = SessionFilter {
        user: search.user,
        mac: mac.map(|mac| mac.to_string()),
        client: search.client,
        active: search.active,
    };
    let entries = async |limit| {
        let sessions = app.database.list_sessions(&filter, search.after, limit);
        sessions.await
    };
    let response = response::list(limit, entries, |s| s.id.to_string(), Session::from).await?;
    actor.saw(KIND, &describe(&filter));
    Ok(response)
}

fn describe(filter: &SessionFilter) -> String {
    let parts: Vec<_> = [
        ("user", &filter.user),
        ("mac", &filter.mac),
        ("client", &filter.client),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some(format!("{key}={}", value.as_ref()?)))
    .collect();
    if parts.is_empty() {
        "all".into()
    } else {
        parts.join(" ")
    }
}

/// For a person who asks for it, or who left.
async fn remove(
    State(app): State<Arc<App>>,
    actor: Actor,
    owner: Result<Query<Owner>, QueryRejection>,
) -> Result<Response, ApiError> {
    let (owner, name) = match owner.map(|Query(owner)| (owner.user, owner.mac)) {
        Ok((Some(user), None)) if !user.is_empty() && !user.contains('\0') => {
            let name = format!("user={user}");
            (SessionOwner::User(user), name)
        }
        Ok((None, Some(mac))) => {
            let mac = mac_address(&mac)?;
            (SessionOwner::Device(mac), format!("mac={mac}"))
        }
        _ => {
            return Err(ApiError::InvalidRequest(
                "the query must have either `user` or `mac`".into(),
            ));
        }
    };
    let deleted = app.database.delete_sessions(&owner).await?;
    actor.did("delete", KIND, &name);
    Ok(reply(StatusCode::OK, &Deleted { deleted }))
}

async fn read(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(id): Key,
) -> Result<Response, ApiError> {
    let id: i64 = id.parse().map_err(|_| ApiError::NotFound)?;
    let entry = app.database.get_session(id).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    actor.saw(KIND, &format!("id={id}"));
    Ok(reply(StatusCode::OK, &Session::from(entry)))
}
