//! What a program sees when a request fails.

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use ulna_database::admin::AdminError;

use crate::response::reply;

#[derive(Debug)]
pub enum ApiError {
    InvalidRequest(String),
    Unauthorized,
    NotFound,
    MethodNotAllowed,
    Conflict,
    AlreadyExists,
    TooLarge,
    InvalidValue(&'static str),
    DatabaseUnavailable,
    Internal,
}

impl From<AdminError> for ApiError {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Conflict => Self::Conflict,
            AdminError::Refused => Self::InvalidValue("the database refuses the value"),
            AdminError::Unavailable(problem) => {
                tracing::error!(problem, "cannot use the database");
                Self::DatabaseUnavailable
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        use StatusCode as S;
        let (status, code, message) = match &self {
            Self::InvalidRequest(problem) => (S::BAD_REQUEST, "invalid_request", problem.as_str()),
            Self::Unauthorized => (S::UNAUTHORIZED, "unauthorized", "a valid token is needed"),
            Self::NotFound => (S::NOT_FOUND, "not_found", "there is nothing here"),
            Self::MethodNotAllowed => (
                S::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "this cannot be done here",
            ),
            Self::Conflict => (
                S::CONFLICT,
                "conflict",
                "another client has the same address",
            ),
            Self::AlreadyExists => (
                S::PRECONDITION_FAILED,
                "already_exists",
                "it exists already; nothing changed",
            ),
            Self::TooLarge => (S::PAYLOAD_TOO_LARGE, "too_large", "the body is too large"),
            Self::InvalidValue(problem) => (S::UNPROCESSABLE_ENTITY, "invalid_value", *problem),
            Self::DatabaseUnavailable => (
                S::SERVICE_UNAVAILABLE,
                "database_unavailable",
                "the database does not answer; read again to see whether anything changed",
            ),
            Self::Internal => (S::INTERNAL_SERVER_ERROR, "internal", "see the log"),
        };
        let mut response = reply(status, &json!({ "code": code, "message": message }));
        if matches!(self, Self::Unauthorized) {
            let scheme = HeaderValue::from_static("Bearer");
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, scheme);
        }
        response
    }
}
