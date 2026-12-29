//! Calling ulna-api. Only this service has the token; browsers never see it.

use std::{sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    http::{HeaderValue, Method, Request, StatusCode, Uri, header, uri::Authority},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use serde::Deserialize;
use tracing::{Instrument, Span, field};

use crate::telemetry::trace;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Far more than the longest list.
const MAX_ANSWER_LEN: usize = 8 * 1024 * 1024;

pub struct Options {
    /// Such as `https://ulna-api.example.com:8443`.
    pub url: String,
    pub token: String,
    /// Instead of the ones the system trusts.
    pub ca: Option<Vec<CertificateDer<'static>>>,
}

pub struct UlnaApi {
    base: String,
    authorization: HeaderValue,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

#[derive(Debug, thiserror::Error)]
pub enum UlnaApiError {
    #[error("ulna-api does not answer")]
    Unreachable,
    /// It said no, for a reason that the administrator should learn.
    #[error("{code}: {message}")]
    Refused {
        status: StatusCode,
        code: String,
        message: String,
    },
    /// It said something that only a wrong setup or a fault explains.
    #[error("ulna-api answered with status {0}")]
    Unexpected(StatusCode),
}

impl UlnaApiError {
    pub fn parts(&self) -> (StatusCode, &str, &str) {
        match self {
            Self::Unreachable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ulna_api_unreachable",
                "ulna-api does not answer; read again to see whether anything changed",
            ),
            Self::Refused {
                status,
                code,
                message,
            } => (*status, code, message),
            Self::Unexpected(_) => (
                StatusCode::BAD_GATEWAY,
                "ulna_api_failed",
                "ulna-api did not accept the request of ulna-admin; see the log",
            ),
        }
    }
}

#[derive(Deserialize)]
struct Problem {
    code: String,
    message: String,
}

/// A request that has not been sent.
pub struct Call {
    pub method: Method,
    /// With escaped parts: see [`segment`].
    pub path: String,
    pub body: Option<Vec<u8>>,
    /// Refuse instead of replacing what exists.
    pub only_new: bool,
}

impl Call {
    pub fn get(path: String) -> Self {
        Self::new(Method::GET, path)
    }

    pub fn new(method: Method, path: String) -> Self {
        Self {
            method,
            path,
            body: None,
            only_new: false,
        }
    }
}

impl UlnaApi {
    pub fn new(options: Options) -> Result<Self, String> {
        let url: Uri = options.url.parse().map_err(|_| "url is not a URL")?;
        let has_host = url.authority().map(Authority::host).is_some();
        let scheme = url.scheme_str();
        if !has_host || !matches!(scheme, Some("http" | "https")) || url.query().is_some() {
            return Err("url must be like https://ulna-api.example.com:8443".into());
        }
        if url.path() != "/" {
            return Err("url must not have a path".into());
        }
        let mut authorization = HeaderValue::try_from(format!("Bearer {}", options.token))
            .map_err(|_| "the token has characters that no token has")?;
        authorization.set_sensitive(true);

        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(Duration::from_secs(5)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls(options.ca, scheme == Some("https"))?)
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(connector);
        Ok(Self {
            base: options.url.trim_end_matches('/').to_owned(),
            authorization,
            client,
        })
    }

    /// Whether others on the network could read the token.
    pub fn is_exposed(&self) -> bool {
        let uri = self.base.parse::<Uri>().unwrap_or_default();
        let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
        let local = host == "localhost"
            || (host.parse::<std::net::IpAddr>()).is_ok_and(|address| address.is_loopback());
        uri.scheme_str() == Some("http") && !local
    }

    /// The body of a successful answer, which is JSON or empty.
    pub async fn call(&self, call: Call) -> Result<Bytes, UlnaApiError> {
        // Not for `/ready`: each time would become a trace.
        let span = if Span::current().is_none() {
            Span::none()
        } else {
            tracing::info_span!(
                "http.client.request",
                otel.name = %call.method,
                otel.kind = "client",
                otel.status_code = field::Empty,
                http.request.method = %call.method,
                http.response.status_code = field::Empty,
            )
        };
        let result = self.send(call).instrument(span.clone()).await;
        if let Err(error @ (UlnaApiError::Unreachable | UlnaApiError::Unexpected(_))) = &result {
            span.record("otel.status_code", "ERROR");
            span.in_scope(|| tracing::error!(%error, "cannot use ulna-api"));
        }
        result
    }

    async fn send(&self, call: Call) -> Result<Bytes, UlnaApiError> {
        let mut request = Request::builder()
            .method(call.method)
            .uri(format!("{}{}", self.base, call.path))
            .header(header::AUTHORIZATION, &self.authorization);
        if call.only_new {
            request = request.header(header::IF_NONE_MATCH, "*");
        }
        if call.body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        for (name, value) in trace::headers(&Span::current()) {
            request = request.header(name, value);
        }
        let request = request.body(Full::from(call.body.unwrap_or_default()));
        let unreachable = |problem: &dyn std::fmt::Display| {
            tracing::warn!(%problem, "no answer from ulna-api");
            UlnaApiError::Unreachable
        };
        let request = request.map_err(|e| unreachable(&e))?;

        let exchange = async {
            let response = self.client.request(request).await;
            let response = response.map_err(|e| unreachable(&with_causes(&e)))?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_ANSWER_LEN);
            let body = body.collect().await.map_err(|e| unreachable(&e))?;
            Ok((status, body.to_bytes()))
        };
        let exchange = tokio::time::timeout(TIMEOUT, exchange).await;
        let (status, body) = exchange.map_err(|e| unreachable(&e))??;
        Span::current().record("http.response.status_code", i64::from(status.as_u16()));
        if status.is_success() {
            return Ok(body);
        }
        match serde_json::from_slice::<Problem>(&body) {
            // Our token or our request is at fault, not the administrator.
            Ok(_) if status == StatusCode::UNAUTHORIZED => Err(UlnaApiError::Unexpected(status)),
            Ok(Problem { code, message }) => Err(UlnaApiError::Refused {
                status,
                code,
                message,
            }),
            // Not from ulna-api, but from something in between.
            Err(_) => Err(UlnaApiError::Unexpected(status)),
        }
    }
}

/// The outermost error alone says little more than "error".
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}

fn tls(ca: Option<Vec<CertificateDer<'static>>>, needed: bool) -> Result<ClientConfig, String> {
    use hyper_rustls::ConfigBuilderExt;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let builder = match ca {
        // A host that trusts nobody must not matter then.
        None if !needed => builder.with_root_certificates(RootCertStore::empty()),
        None => builder
            .with_native_roots()
            .map_err(|e| format!("cannot read what the system trusts: {e}"))?,
        Some(certificates) => {
            let mut roots = RootCertStore::empty();
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|e| format!("ca_file: {e}"))?;
            }
            if roots.is_empty() {
                return Err("ca_file: there is no certificate".into());
            }
            builder.with_root_certificates(roots)
        }
    };
    Ok(builder.with_no_client_auth())
}

/// A name as one part of a path. `None` for names that would mean another
/// path: proxies and browsers resolve them.
pub fn segment(name: &str) -> Option<String> {
    (!matches!(name, "" | "." | "..")).then(|| escape(name))
}

/// For parts of paths and values of queries (RFC 3986 section 2.1).
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for octet in text.bytes() {
        if octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~') {
            escaped.push(octet.into());
        } else {
            escaped.push_str(&format!("%{octet:02X}"));
        }
    }
    escaped
}

#[cfg(test)]
mod tests;
