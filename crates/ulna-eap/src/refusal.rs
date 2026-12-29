//! Failures that are the answer to a peer, not errors of the server.

use ulna_auth::Reason;

/// Why the authentication failed, and more for the log.
pub(crate) struct Refusal(pub Reason, pub String);

impl Refusal {
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self(reason, detail.into())
    }
}
