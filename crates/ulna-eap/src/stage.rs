//! What a round trip is about, for people who read a trace.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The peer says who it is, and is offered a method.
    Identity,
    /// The peer asks for another method than the one offered.
    MethodChange,
    TlsHandshake,
    /// Part of a TLS message that is too long for one packet.
    TlsFragment,
    /// The peer says inside the tunnel who it is.
    InnerIdentity,
    /// The proof of the user, such as a password.
    Login,
    /// The peer agrees with what the server said inside the tunnel.
    InnerConfirmation,
    /// The response made no sense, so the request is repeated.
    Invalid,
}

impl Stage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::MethodChange => "method change",
            Self::TlsHandshake => "tls handshake",
            Self::TlsFragment => "tls fragment",
            Self::InnerIdentity => "inner identity",
            Self::Login => "login",
            Self::InnerConfirmation => "inner confirmation",
            Self::Invalid => "invalid response",
        }
    }
}
