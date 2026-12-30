//! What every request needs.

use axum::http::HeaderName;

use crate::{
    cookie::LoginCookie,
    password::Passwords,
    store::Store,
    telemetry::{HttpMetrics, LoginMetrics},
    ulna_api::UlnaApi,
    web::Web,
};

pub struct App {
    pub store: Store,
    pub ulna_api: UlnaApi,
    pub passwords: Passwords,
    pub cookie: LoginCookie,
    /// What browsers call this service: `https://admin.example.com`.
    pub origin: String,
    pub address_header: Option<HeaderName>,
    pub web: Option<Web>,
    pub metrics: HttpMetrics,
    pub logins: LoginMetrics,
}
