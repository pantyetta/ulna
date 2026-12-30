use axum::{Router, extract::Request as Incoming, response::IntoResponse, routing::any};

use super::*;

/// An ulna-api that answers every request in the same way, and shows what came.
async fn api(status: u16, body: &'static str) -> (UlnaApi, tokio::sync::mpsc::Receiver<Incoming>) {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let answer = move |request: Incoming| async move {
        let _ = sender.send(request).await;
        (StatusCode::from_u16(status).unwrap(), body).into_response()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, Router::new().fallback(any(answer))).into_future());
    (open(&url).unwrap(), receiver)
}

fn open(url: &str) -> Result<UlnaApi, String> {
    UlnaApi::new(Options {
        url: url.into(),
        token: "ulna_secret".into(),
        ca: None,
    })
}

#[tokio::test]
async fn requests_have_the_token_and_the_body() {
    let (api, mut requests) = api(200, "{}").await;
    let call = Call {
        body: Some(b"{\"a\":1}".to_vec()),
        only_new: true,
        ..Call::new(Method::PUT, "/v1/users/a%2Fb".into())
    };
    assert_eq!(api.call(call).await.unwrap(), "{}");
    let request = requests.recv().await.unwrap();
    assert_eq!(request.uri(), "/v1/users/a%2Fb");
    let header = |name: &str| request.headers().get(name).unwrap().to_str().unwrap();
    assert_eq!(header("authorization"), "Bearer ulna_secret");
    assert_eq!(header("if-none-match"), "*");
    assert_eq!(header("content-type"), "application/json");
}

#[tokio::test]
async fn refusals_are_told_from_faults() {
    let get = async |status, body| {
        let (api, _requests) = api(status, body).await;
        let error = api.call(Call::get("/".into())).await.unwrap_err();
        let (status, code, _) = error.parts();
        (status.as_u16(), code.to_owned())
    };
    let conflict = "{\"code\": \"conflict\", \"message\": \"m\"}";
    assert_eq!(get(409, conflict).await, (409, "conflict".into()));
    // The administrator must not be asked to log in for this one.
    let unauthorized = "{\"code\": \"unauthorized\", \"message\": \"m\"}";
    assert_eq!(
        get(401, unauthorized).await,
        (502, "ulna_api_failed".into())
    );
    assert_eq!(get(502, "<html>").await, (502, "ulna_api_failed".into()));
    assert_eq!(get(302, "").await, (502, "ulna_api_failed".into()));
}

#[tokio::test]
async fn nobody_there() {
    let api = open("http://127.0.0.1:1").unwrap();
    let error = api.call(Call::get("/".into())).await.unwrap_err();
    assert!(matches!(error, UlnaApiError::Unreachable));
}

#[test]
fn urls() {
    for bad in ["", "/v1", "ftp://a", "https://a/v1", "https://a?b"] {
        assert!(open(bad).is_err(), "{bad}");
    }
    assert!(!open("https://api.example").unwrap().is_exposed());
    assert!(!open("http://[::1]:8080/").unwrap().is_exposed());
    assert!(open("http://api.example").unwrap().is_exposed());
}

#[test]
fn a_name_stays_one_part_of_the_path() {
    assert_eq!(
        segment("a/b?c 日").as_deref(),
        Some("a%2Fb%3Fc%20%E6%97%A5")
    );
    for name in ["", ".", ".."] {
        assert_eq!(segment(name), None);
    }
}
