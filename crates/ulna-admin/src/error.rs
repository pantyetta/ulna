//! What the pages see when a request fails: `{"code": ..., "message": ...}`.
//! The pages know the codes; the message is for the log and for other programs.

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;

use crate::ulna_api::UlnaApiError;

#[derive(Debug)]
pub enum ApiError {
    InvalidRequest(&'static str),
    InvalidValue(&'static str),
    WrongLogin,
    WrongPassword,
    TooManyLogins,
    Unauthorized,
    WrongOrigin,
    NotFound,
    MethodNotAllowed,
    TooLarge,
    DatabaseUnavailable,
    Internal,
    UlnaApi(UlnaApiError),
}

impl From<UlnaApiError> for ApiError {
    fn from(error: UlnaApiError) -> Self {
        Self::UlnaApi(error)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "cannot use the database");
        Self::DatabaseUnavailable
    }
}

impl ApiError {
    fn parts(&self) -> (StatusCode, &str, &str) {
        use StatusCode as S;
        match self {
            Self::InvalidRequest(problem) => (S::BAD_REQUEST, "invalid_request", problem),
            Self::InvalidValue(problem) => (S::UNPROCESSABLE_ENTITY, "invalid_value", problem),
            Self::WrongLogin => (S::FORBIDDEN, "wrong_login", "wrong name or password"),
            Self::WrongPassword => (S::FORBIDDEN, "wrong_password", "wrong current password"),
            Self::TooManyLogins => (S::TOO_MANY_REQUESTS, "too_many_logins", "wait 15 minutes"),
            Self::Unauthorized => (S::UNAUTHORIZED, "unauthorized", "log in first"),
            Self::WrongOrigin => (
                S::FORBIDDEN,
                "wrong_origin",
                "changes need an Origin header with the public_url of this service",
            ),
            Self::NotFound => (S::NOT_FOUND, "not_found", "there is nothing here"),
            Self::MethodNotAllowed => (
                S::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "this cannot be done here",
            ),
            Self::TooLarge => (S::PAYLOAD_TOO_LARGE, "too_large", "the body is too large"),
            Self::DatabaseUnavailable => (
                S::SERVICE_UNAVAILABLE,
                "admin_database_unavailable",
                "the database of ulna-admin does not answer",
            ),
            Self::Internal => (S::INTERNAL_SERVER_ERROR, "internal", "see the log"),
            Self::UlnaApi(error) => error.parts(),
        }
    }

    pub fn code(&self) -> &str {
        self.parts().1
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.parts();
        reply(status, &json!({ "code": code, "message": message }))
    }
}

pub fn reply(status: StatusCode, body: &impl Serialize) -> Response {
    match serde_json::to_vec(body) {
        Ok(body) => (status, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
