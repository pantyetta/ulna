//! What ulna-api manages: users, devices and the two kinds of clients. All
//! work alike, and ulna-api checks the values, so they share this code.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::recorded::recorded;
use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::{Body, Key, Parameters},
    store::Subject,
    ulna_api::{Call, escape, segment},
};

#[derive(Debug, Clone, Copy)]
struct Resource {
    /// In our paths and in those of ulna-api.
    path: &'static str,
    /// In the record of actions.
    kind: &'static str,
    /// The field that identifies one.
    key: &'static str,
    /// How ulna-api changes one.
    change: Change,
}

/// With `Put`, there is only one field, which every change has.
#[derive(Debug, Clone, Copy)]
enum Change {
    Put,
    Patch,
}

const RESOURCES: [Resource; 4] = [
    Resource {
        path: "users",
        kind: "user",
        key: "name",
        change: Change::Patch,
    },
    Resource {
        path: "devices",
        kind: "device",
        key: "mac",
        change: Change::Put,
    },
    Resource {
        path: "clients",
        kind: "client",
        key: "name",
        change: Change::Patch,
    },
    Resource {
        path: "radsec-clients",
        kind: "radsec_client",
        key: "name",
        change: Change::Patch,
    },
];

pub fn routes() -> Router<Arc<App>> {
    RESOURCES.into_iter().fold(Router::new(), |all, resource| {
        let path = resource.path;
        let routes = Router::new()
            .route(&format!("/api/{path}"), get(list).post(create))
            .route(
                &format!("/api/{path}/{{name}}"),
                get(read).patch(change).delete(delete),
            )
            .layer(Extension(resource));
        all.merge(routes)
    })
}

impl Resource {
    fn at(&self, name: &str) -> Result<String, ApiError> {
        let segment = segment(name).ok_or(ApiError::InvalidValue("this name is not possible"))?;
        Ok(format!("/v1/{}/{segment}", self.path))
    }

    fn subject(&self, action: &'static str, name: String, body: &Map<String, Value>) -> Subject {
        Subject {
            action,
            kind: self.kind,
            name,
            fields: body.keys().cloned().collect(),
        }
    }
}

pub fn json(status: StatusCode, body: Bytes) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    search: Option<String>,
    after: Option<String>,
}

async fn list(
    State(app): State<Arc<App>>,
    Extension(resource): Extension<Resource>,
    Parameters(page): Parameters<Page>,
) -> Result<Response, ApiError> {
    let query: Vec<String> = [("search", page.search), ("after", page.after)]
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}={}", escape(&value?))))
        .collect();
    let path = format!("/v1/{}?{}", resource.path, query.join("&"));
    Ok(json(
        StatusCode::OK,
        app.ulna_api.call(Call::get(path)).await?,
    ))
}

async fn read(
    State(app): State<Arc<App>>,
    Extension(resource): Extension<Resource>,
    Key(name): Key,
) -> Result<Response, ApiError> {
    let call = Call::get(resource.at(&name)?);
    Ok(json(StatusCode::OK, app.ulna_api.call(call).await?))
}

async fn create(
    State(app): State<Arc<App>>,
    Extension(resource): Extension<Resource>,
    actor: Actor,
    Body(mut body): Body<Map<String, Value>>,
) -> Result<Response, ApiError> {
    let Some(Value::String(name)) = body.remove(resource.key) else {
        return Err(ApiError::InvalidRequest("the name is missing"));
    };
    let call = Call {
        body: Some(to_json(&body)?),
        only_new: true,
        ..Call::new(Method::PUT, resource.at(&name)?)
    };
    let subject = resource.subject("create", name, &body);
    let body = act(app, actor, subject, call).await?;
    Ok(json(StatusCode::CREATED, body))
}

async fn change(
    State(app): State<Arc<App>>,
    Extension(resource): Extension<Resource>,
    actor: Actor,
    Key(name): Key,
    Body(body): Body<Map<String, Value>>,
) -> Result<Response, ApiError> {
    let method = match resource.change {
        Change::Put => Method::PUT,
        Change::Patch => Method::PATCH,
    };
    let call = Call {
        body: Some(to_json(&body)?),
        ..Call::new(method, resource.at(&name)?)
    };
    let subject = resource.subject("change", name, &body);
    let body = act(app, actor, subject, call).await?;
    Ok(json(StatusCode::OK, body))
}

async fn delete(
    State(app): State<Arc<App>>,
    Extension(resource): Extension<Resource>,
    actor: Actor,
    Key(name): Key,
) -> Result<StatusCode, ApiError> {
    let call = Call::new(Method::DELETE, resource.at(&name)?);
    let subject = resource.subject("delete", name, &Map::new());
    act(app, actor, subject, call).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn to_json(body: &Map<String, Value>) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(body).map_err(|_| ApiError::Internal)
}

pub async fn act(
    app: Arc<App>,
    actor: Actor,
    subject: Subject,
    call: Call,
) -> Result<Bytes, ApiError> {
    let work = {
        let app = Arc::clone(&app);
        async move { Ok(app.ulna_api.call(call).await?) }
    };
    recorded(app, actor, subject, work).await
}
