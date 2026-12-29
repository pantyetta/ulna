//! Reasons for not answering.

/// Why a packet got no reply. The value is a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Discard {
    UnknownClient,
    MalformedPacket,
    UnsupportedCode,
    MalformedAttributes,
    MissingMessageAuthenticator,
    InvalidMessageAuthenticator,
    Overloaded,
    TooManyStatusQueries,
    NotReady,
    Superseded,
    ReplyTooLong,
    SendFailed,
    UserStoreFailed,
    InvalidRequestAuthenticator,
    InvalidAccounting,
    UnsupportedAccountingStatus,
    AccountingFailed,
    InternalError,
}

impl Discard {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownClient => "unknown_client",
            Self::MalformedPacket => "malformed_packet",
            Self::UnsupportedCode => "unsupported_code",
            Self::MalformedAttributes => "malformed_attributes",
            Self::MissingMessageAuthenticator => "missing_message_authenticator",
            Self::InvalidMessageAuthenticator => "invalid_message_authenticator",
            Self::Overloaded => "overloaded",
            Self::TooManyStatusQueries => "too_many_status_queries",
            Self::NotReady => "not_ready",
            Self::Superseded => "superseded",
            Self::ReplyTooLong => "reply_too_long",
            Self::SendFailed => "send_failed",
            Self::UserStoreFailed => "user_store_failed",
            Self::InvalidRequestAuthenticator => "invalid_request_authenticator",
            Self::InvalidAccounting => "invalid_accounting",
            Self::UnsupportedAccountingStatus => "unsupported_accounting_status",
            Self::AccountingFailed => "accounting_failed",
            Self::InternalError => "internal_error",
        }
    }
}
