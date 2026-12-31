//! What can be tested without a database.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use axum::{
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request},
};
use serde_json::Value;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use ulna_database::{Database, Keys, Options};
use ulna_telemetry::metrics::HttpMetrics;

use super::{openapi::OPENAPI, *};
use crate::{
    actor::Peer,
    tokens::{self, Tokens},
};

struct Api {
    router: Router,
    token: String,
}

impl Api {
    /// Nothing listens at the address of the database.
    fn new() -> Self {
        let (token, hash) = tokens::generate().unwrap();
        let mut tokens = Tokens::default();
        tokens.insert("test", &hash).unwrap();
        let database = Database::new(&Options {
            url: "postgres://127.0.0.1:1/none".into(),
            max_connections: NonZeroU32::MIN,
            timeout: Duration::from_millis(200),
        });
        let router = router(Arc::new(App {
            database: database.unwrap(),
            keys: Arc::new(Keys::parse(b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap()),
            tokens,
            hashing: Semaphore::new(1),
            metrics: HttpMetrics::new("http"),
        }));
        Self {
            router,
            token: token.to_string(),
        }
    }

    async fn send(&self, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", token)
            .body(Body::from(body.to_owned()))
            .unwrap();
        let peer = Peer("192.0.2.1:1".parse().unwrap());
        request.extensions_mut().insert(ConnectInfo(peer));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// The status, and the code of the error.
    async fn code(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let token = format!("Bearer {}", self.token);
        let (status, body) = self.send(method, path, &token, body).await;
        assert!(!body.contains("hunter2"), "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        (status, body["code"].as_str().unwrap().to_owned())
    }
}

#[tokio::test]
async fn the_description_has_the_paths_that_exist() {
    let api = Api::new();
    let description: Value = serde_json::from_str(OPENAPI).unwrap();
    for (path, item) in description["paths"].as_object().unwrap() {
        let path = path
            .replace("{name}", "x")
            .replace("{mac}", "001122aabbcc")
            .replace("{id}", "1");
        for method in ["get", "put", "patch", "delete", "post"] {
            let bearer = format!("bearer {}", api.token);
            let method_name = method.to_uppercase();
            let (status, _) = api.send(&method_name, &path, &bearer, "").await;
            assert_ne!(status, 404, "{method} {path}");
            assert_eq!(item.get(method).is_some(), status != 405, "{method} {path}");
        }
        let is_public = item["get"].get("security").is_some();
        for token in [
            "",
            "Bearer",
            "Bearer ",
            "Bearer wrong",
            "Basic x",
            &api.token,
        ] {
            let (status, _) = api.send("GET", &path, token, "").await;
            assert_eq!(status != 401, is_public, "{path} {token:?}");
        }
    }
    let (status, _) = api.send("GET", "/v1/nothing", "Bearer wrong", "").await;
    assert_eq!(status, 401);
    assert_eq!(api.code("GET", "/v1/nothing", "").await.0, 404);
}

#[test]
fn references_in_the_description_lead_somewhere() {
    fn check(value: &Value, whole: &Value) {
        if let Some(target) = value.get("$ref").and_then(Value::as_str) {
            let pointer = target.strip_prefix('#').unwrap();
            assert!(whole.pointer(pointer).is_some(), "{target}");
        }
        match value {
            Value::Object(fields) => fields.values().for_each(|v| check(v, whole)),
            Value::Array(items) => items.iter().for_each(|v| check(v, whole)),
            _ => {}
        }
    }
    let description = serde_json::from_str(OPENAPI).unwrap();
    check(&description, &description);
}

#[tokio::test]
async fn bad_requests_never_reach_the_database() {
    let api = Api::new();
    let long = format!("/v1/users/{}", "x".repeat(254));
    let large = "x".repeat(MAX_BODY_LEN + 1);
    let invalid = (400, "invalid_request");
    let value = (422, "invalid_value");
    for (method, path, body, (status, code)) in [
        ("PUT", "/v1/users/a", "", invalid),
        ("PUT", "/v1/users/a", "{}", invalid),
        ("PUT", "/v1/users/a", r#"{"password": ""}"#, invalid),
        (
            "PUT",
            "/v1/users/a",
            r#"{"password": ["hunter2"]}"#,
            invalid,
        ),
        (
            "PUT",
            "/v1/users/a",
            r#"{"password": "x", "hunter2": 1}"#,
            invalid,
        ),
        (
            "PUT",
            "/v1/users/a",
            r#"{"password": "x", "storage": "hunter2"}"#,
            invalid,
        ),
        ("PUT", "/v1/users/a%00b", r#"{"password": "x"}"#, invalid),
        ("PUT", "/v1/users/%ff", r#"{"password": "x"}"#, invalid),
        ("PUT", &long, r#"{"password": "x"}"#, value),
        (
            "PUT",
            "/v1/users/a",
            r#"{"password": "x", "vlan": 4095}"#,
            value,
        ),
        ("PATCH", "/v1/users/a", r#"{"vlan": 0}"#, value),
        ("PATCH", "/v1/users/a", r#"{"storage": "nt_hash"}"#, value),
        ("PUT", "/v1/users/a", &large, (413, "too_large")),
        ("GET", "/v1/users?limit=0", "", invalid),
        ("GET", "/v1/users?limit=1001", "", invalid),
        ("GET", "/v1/users?offset=1", "", invalid),
        ("GET", "/v1/users?search=a%00", "", invalid),
        ("GET", "/v1/devices/printer", "", value),
        ("GET", "/v1/sessions?mac=printer", "", value),
        ("GET", "/v1/sessions?active=maybe", "", invalid),
        ("GET", "/v1/sessions?after=x", "", invalid),
        ("GET", "/v1/sessions?limit=0", "", invalid),
        ("GET", "/v1/sessions?user=a%00", "", invalid),
        ("DELETE", "/v1/sessions", "", invalid),
        ("DELETE", "/v1/sessions?user=", "", invalid),
        ("DELETE", "/v1/sessions?client=a", "", invalid),
        (
            "DELETE",
            "/v1/sessions?user=a&mac=02005e005301",
            "",
            invalid,
        ),
        ("DELETE", "/v1/sessions?mac=printer", "", value),
        ("GET", "/v1/sessions/x", "", (404, "not_found")),
        (
            "PUT",
            "/v1/clients/unknown",
            r#"{"address": "192.0.2.1", "secret": "x"}"#,
            value,
        ),
        (
            "PUT",
            "/v1/clients/a",
            r#"{"address": "192.0.2.1/24", "secret": "x"}"#,
            value,
        ),
        (
            "PUT",
            "/v1/clients/a",
            r#"{"address": "hunter2", "secret": "x"}"#,
            value,
        ),
        (
            "PUT",
            "/v1/clients/a",
            r#"{"address": "192.0.2.1"}"#,
            invalid,
        ),
        ("PATCH", "/v1/clients/a", r#"{"secret": ""}"#, invalid),
        (
            "PUT",
            "/v1/radsec-clients/unknown",
            r#"{"certificate_name": "a.example"}"#,
            value,
        ),
        (
            "PUT",
            "/v1/radsec-clients/a",
            r#"{"certificate_name": "a.example", "address": "hunter2"}"#,
            value,
        ),
        ("PUT", "/v1/radsec-clients/a", "{}", invalid),
        (
            "PUT",
            "/v1/radsec-clients/a",
            r#"{"certificate_name": "a.example", "secret": "hunter2"}"#,
            invalid,
        ),
        ("GET", "/v1/users/a", "", (503, "database_unavailable")),
    ] {
        let result = api.code(method, path, body).await;
        assert_eq!(
            result,
            (status, code.to_owned()),
            "{method} {path} {body:.60}"
        );
    }
    assert_eq!(api.send("GET", "/live", "", "").await.0, 200);
    assert_eq!(api.send("GET", "/ready", "", "").await.0, 503);
}
