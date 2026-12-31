//! Reading requests. Problems never quote what was sent, which may be a
//! password.

use std::net::IpAddr;

use axum::{
    body::Bytes,
    extract::{FromRequest, FromRequestParts, Path, Query, Request},
    http::{HeaderMap, StatusCode, header, request::Parts},
};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error as _};
use ulna_auth::VlanId;
use ulna_database::admin::IfPresent;
use zeroize::Zeroizing;

use crate::error::ApiError;

pub const DEFAULT_LIMIT: i64 = 100;
pub const MAX_LIMIT: i64 = 1000;

/// The body, as JSON.
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        let bytes = Bytes::from_request(request, state).await.map_err(|e| {
            if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::TooLarge
            } else {
                ApiError::InvalidRequest("cannot read the body".into())
            }
        })?;
        serde_json::from_slice(&bytes).map(Self).map_err(|e| {
            ApiError::InvalidRequest(format!(
                "the body is not what /v1/openapi.json describes: see line {}, column {}",
                e.line(),
                e.column()
            ))
        })
    }
}

/// The last part of the path.
pub struct Key(pub String);

impl<S: Send + Sync> FromRequestParts<S> for Key {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match Path::<String>::from_request_parts(parts, state).await {
            Ok(Path(key)) if !key.contains('\0') => Ok(Self(key)),
            _ => Err(ApiError::InvalidRequest("the path is not valid".into())),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPage {
    #[serde(default)]
    search: String,
    #[serde(default)]
    after: String,
    limit: Option<i64>,
}

/// Which part of a list.
pub struct Page {
    /// Only entries with this in what identifies them. Empty: all.
    pub search: String,
    pub after: String,
    pub limit: i64,
}

impl<S: Send + Sync> FromRequestParts<S> for Page {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let query = Query::<RawPage>::from_request_parts(parts, state).await;
        let page = query.ok().map(|Query(raw)| Self {
            search: raw.search,
            after: raw.after,
            limit: raw.limit.unwrap_or(DEFAULT_LIMIT),
        });
        page.filter(|p| (1..=MAX_LIMIT).contains(&p.limit))
            .filter(|p| !p.after.contains('\0') && !p.search.contains('\0'))
            .ok_or_else(|| {
                ApiError::InvalidRequest(format!(
                    "the query may have `search`, `after`, and `limit` from 1 to {MAX_LIMIT}"
                ))
            })
    }
}

/// `If-None-Match: *` (RFC 9110 section 13.1.2).
pub struct Precondition(pub IfPresent);

impl<S: Sync> FromRequestParts<S> for Precondition {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        precondition(&parts.headers).map(Self)
    }
}

fn precondition(headers: &HeaderMap) -> Result<IfPresent, ApiError> {
    match headers.get(header::IF_NONE_MATCH).map(|v| v.as_bytes()) {
        None => Ok(IfPresent::Replace),
        Some(b"*") => Ok(IfPresent::Keep),
        Some(_) => Err(ApiError::InvalidRequest(
            "If-None-Match can only be *".into(),
        )),
    }
}

/// A password or a shared secret.
pub struct Secret(pub Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d).map(Zeroizing::new)?;
        if text.is_empty() {
            return Err(D::Error::custom("empty"));
        }
        Ok(Self(text))
    }
}

/// Tells `null` from a field that is not there; use with `serde(default)`.
pub fn present<'de, T, D>(d: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(d).map(Some)
}

/// ulna counts packets from unknown clients under a name of its own.
pub fn client_name(name: &str) -> Result<(), ApiError> {
    if name == "unknown" {
        return Err(ApiError::InvalidValue("this name is reserved"));
    }
    Ok(())
}

pub fn network(text: &str) -> Result<String, ApiError> {
    let network = text
        .parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from));
    match network {
        Ok(network) if network == network.trunc() => Ok(network.to_string()),
        Ok(_) => Err(ApiError::InvalidValue("the address has host bits set")),
        Err(_) => Err(ApiError::InvalidValue(
            "address must be an IP address or a network",
        )),
    }
}

pub fn vlan(number: Option<i64>) -> Result<Option<VlanId>, ApiError> {
    number
        .map(|n| VlanId::new(n).ok_or(ApiError::InvalidValue("vlan must be 1 to 4094")))
        .transpose()
}
