//! Authentication framework, PAP and CHAP (design 0003).

mod password;
mod store;

pub use password::{PasswordAuthenticator, hash_password};
pub use store::{Credential, CredentialError, CredentialStore, StaticStore, StoreError};

use ulna_proto::{AttributeType, Attributes, Authenticator};

/// Attributes to add to a reply, in order.
pub type ReplyAttributes = Vec<(AttributeType, Vec<u8>)>;

/// A request that has passed verification.
pub struct AccessRequest<'a> {
    pub attributes: Attributes<'a>,
    pub authenticator: &'a Authenticator,
    /// Shared with the client.
    pub secret: &'a [u8],
}

/// What to answer to one Access-Request.
#[derive(Clone)]
pub enum Outcome {
    Accept(ReplyAttributes),
    Reject(ReplyAttributes),
    /// The authentication continues: the client answers with another request.
    Challenge(ReplyAttributes),
}

pub struct Decision {
    pub outcome: Outcome,
    pub method: Method,
    /// For operators only, never sent to the client.
    pub reason: Reason,
    /// Who was authenticated, where that differs from User-Name.
    pub identity: Option<String>,
    /// More about the reason, for the log.
    pub detail: Option<String>,
}

impl Decision {
    #[must_use]
    pub fn reject(method: Method, reason: Reason) -> Self {
        Self {
            outcome: Outcome::Reject(ReplyAttributes::new()),
            method,
            reason,
            identity: None,
            detail: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The request did not say, or said it wrongly.
    None,
    Pap,
    Chap,
    Eap,
    EapTls,
}

impl Method {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pap => "pap",
            Self::Chap => "chap",
            Self::Eap => "eap",
            Self::EapTls => "eap-tls",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Ok,
    UnknownUser,
    WrongPassword,
    NoUserName,
    NoCredentials,
    AmbiguousCredentials,
    MalformedCredentials,
    /// CHAP needs the cleartext password, but only a hash is stored.
    CleartextRequired,
    UnsupportedMethod,
    InvalidEapPacket,
    /// The State belongs to no conversation, or to another client.
    UnknownSession,
    MethodRefused,
    TlsFailed,
    CertificateRejected,
    /// The peer has yet to answer.
    InProgress,
}

impl Reason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::UnknownUser => "unknown_user",
            Self::WrongPassword => "wrong_password",
            Self::NoUserName => "no_user_name",
            Self::NoCredentials => "no_credentials",
            Self::AmbiguousCredentials => "ambiguous_credentials",
            Self::MalformedCredentials => "malformed_credentials",
            Self::CleartextRequired => "cleartext_required",
            Self::UnsupportedMethod => "unsupported_method",
            Self::InvalidEapPacket => "invalid_eap_packet",
            Self::UnknownSession => "unknown_session",
            Self::MethodRefused => "method_refused",
            Self::TlsFailed => "tls_failed",
            Self::CertificateRejected => "certificate_rejected",
            Self::InProgress => "in_progress",
        }
    }
}
