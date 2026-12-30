//! Who was connected when and where. This is personal data: it stays on record
//! who looked at it.

use std::sync::Arc;

use axum::{
    Router,
    extract::State,
    http::{Method, StatusCode},
    response::Response,
    routing::get,
};
use serde::Deserialize;

use super::resources::{act, json};
use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::Parameters,
    store::Subject,
    ulna_api::{Call, escape},
};

const PATH: &str = "/v1/sessions";

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/connections", get(list).delete(delete))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Filter {
    user: Option<String>,
    mac: Option<String>,
    client: Option<String>,
    active: Option<bool>,
    after: Option<i64>,
}

impl Filter {
    fn path(&self) -> String {
        let text = |name, value: &Option<String>| Some((name, escape(value.as_deref()?)));
        let parts: Vec<String> = [
            text("user", &self.user),
            text("mac", &self.mac),
            text("client", &self.client),
            self.active.map(|active| ("active", active.to_string())),
            self.after.map(|after| ("after", after.to_string())),
        ]
        .into_iter()
        .flatten()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
        format!("{PATH}?{}", parts.join("&"))
    }

    fn subject(self, action: &'static str) -> Subject {
        Subject {
            action,
            kind: "connections",
            name: self.user.or(self.mac).or(self.client).unwrap_or_default(),
            fields: Vec::new(),
        }
    }
}

async fn list(
    State(app): State<Arc<App>>,
    actor: Actor,
    Parameters(filter): Parameters<Filter>,
) -> Result<Response, ApiError> {
    let call = Call::get(filter.path());
    let body = act(app, actor, filter.subject("view"), call).await?;
    Ok(json(StatusCode::OK, body))
}

/// Of one user or of one device.
async fn delete(
    State(app): State<Arc<App>>,
    actor: Actor,
    Parameters(filter): Parameters<Filter>,
) -> Result<Response, ApiError> {
    let more = filter.client.is_some() || filter.active.is_some() || filter.after.is_some();
    if more || filter.user.is_some() == filter.mac.is_some() {
        return Err(ApiError::InvalidRequest("give either a user or a mac"));
    }
    let call = Call::new(Method::DELETE, filter.path());
    let body = act(app, actor, filter.subject("delete"), call).await?;
    Ok(json(StatusCode::OK, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_do_not_become_other_parameters() {
        let filter = Filter {
            user: Some("a&mac=b".into()),
            active: Some(true),
            after: Some(7),
            ..Filter::default()
        };
        let expected = "/v1/sessions?user=a%26mac%3Db&active=true&after=7";
        assert_eq!(filter.path(), expected);
    }
}
