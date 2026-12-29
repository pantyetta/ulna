//! Who sends a request, and the record of what they changed.

use std::{net::SocketAddr, sync::Arc};

use axum::{extract::FromRequestParts, http::request::Parts};

use ulna_telemetry::names::AUDIT_TARGET;

use crate::error::ApiError;

/// The address a connection comes from.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// Who sends the request.
#[derive(Debug, Clone)]
pub struct Actor {
    pub token: Arc<str>,
    pub peer: SocketAddr,
}

impl Actor {
    /// Records a change that was made (design 0015 section 4).
    pub fn did(&self, action: &str, kind: &str, name: &str) {
        tracing::info!(
            target: AUDIT_TARGET,
            token = &*self.token,
            peer = %self.peer,
            action,
            kind,
            name,
            "changed"
        );
    }

    /// Records who looked at what people did (design 0017).
    pub fn saw(&self, kind: &str, name: &str) {
        tracing::info!(
            target: AUDIT_TARGET,
            token = &*self.token,
            peer = %self.peer,
            action = "read",
            kind,
            name,
            "read"
        );
    }
}

impl<S: Sync> FromRequestParts<S> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        // The router lets nobody through without one.
        parts
            .extensions
            .get()
            .cloned()
            .ok_or(ApiError::Unauthorized)
    }
}
