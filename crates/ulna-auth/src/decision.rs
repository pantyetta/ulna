//! The result of an authentication.

use ulna_proto::AttributeType;

use crate::VlanId;

/// Attributes to add to a reply, in order.
pub type ReplyAttributes = Vec<(AttributeType, Vec<u8>)>;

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
    /// Where to put the user, with an Accept.
    pub vlan: Option<VlanId>,
    /// Who it was, where that is known better than from User-Name.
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
            vlan: None,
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
    /// Version 1, which is not supported.
    MsChap,
    MsChapV2,
    Eap,
    EapTls,
    /// The method inside the tunnel is not known yet.
    EapTtls,
    EapTtlsPap,
    EapTtlsChap,
    EapTtlsMsChapV2,
    EapTtlsEapMd5,
    EapTtlsEapMsChapV2,
    EapPeap,
    EapPeapMsChapV2,
    /// Without a tunnel.
    EapMd5,
    MacPap,
    MacChap,
    MacEapMd5,
}

impl Method {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pap => "pap",
            Self::Chap => "chap",
            Self::MsChap => "mschap",
            Self::MsChapV2 => "mschapv2",
            Self::Eap => "eap",
            Self::EapTls => "eap-tls",
            Self::EapTtls => "eap-ttls",
            Self::EapTtlsPap => "eap-ttls/pap",
            Self::EapTtlsChap => "eap-ttls/chap",
            Self::EapTtlsMsChapV2 => "eap-ttls/mschapv2",
            Self::EapTtlsEapMd5 => "eap-ttls/eap-md5",
            Self::EapTtlsEapMsChapV2 => "eap-ttls/eap-mschapv2",
            Self::EapPeap => "eap-peap",
            Self::EapPeapMsChapV2 => "eap-peap/mschapv2",
            Self::EapMd5 => "eap-md5",
            Self::MacPap => "mac/pap",
            Self::MacChap => "mac/chap",
            Self::MacEapMd5 => "mac/eap-md5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Ok,
    UnknownUser,
    WrongPassword,
    /// What the user store holds makes no sense.
    InvalidEntry,
    UnknownDevice,
    /// Calling-Station-Id is missing or names another device.
    MacMismatch,
    NoUserName,
    NoCredentials,
    AmbiguousCredentials,
    MalformedCredentials,
    /// The password is stored in a form that the method cannot use.
    IncompatiblePassword,
    UnsupportedMethod,
    InvalidEapPacket,
    /// The State belongs to no conversation, or to another client.
    UnknownSession,
    MethodRefused,
    TlsFailed,
    CertificateRejected,
    /// The tunnel and what happened inside it have different ends.
    BindingFailed,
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
            Self::InvalidEntry => "invalid_entry",
            Self::UnknownDevice => "unknown_device",
            Self::MacMismatch => "mac_mismatch",
            Self::NoUserName => "no_user_name",
            Self::NoCredentials => "no_credentials",
            Self::AmbiguousCredentials => "ambiguous_credentials",
            Self::MalformedCredentials => "malformed_credentials",
            Self::IncompatiblePassword => "incompatible_password",
            Self::UnsupportedMethod => "unsupported_method",
            Self::InvalidEapPacket => "invalid_eap_packet",
            Self::UnknownSession => "unknown_session",
            Self::MethodRefused => "method_refused",
            Self::TlsFailed => "tls_failed",
            Self::CertificateRejected => "certificate_rejected",
            Self::BindingFailed => "binding_failed",
            Self::InProgress => "in_progress",
        }
    }
}
