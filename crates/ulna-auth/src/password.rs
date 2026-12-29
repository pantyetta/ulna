//! Requests that carry a password: chooses between PAP and CHAP.

mod chap;
mod hash;
mod pap;

use ulna_proto::AttributeType;

use self::hash::HashChecker;
pub use self::hash::hash_password;
use crate::{
    AccessRequest, CredentialStore, Decision, Method, Outcome, Reason, ReplyAttributes, StoreError,
};

#[derive(Debug)]
pub struct PasswordAuthenticator {
    hashes: HashChecker,
}

impl Default for PasswordAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordAuthenticator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            hashes: HashChecker::new(),
        }
    }

    pub async fn authenticate<S: CredentialStore>(
        &self,
        store: &S,
        request: &AccessRequest<'_>,
    ) -> Result<Decision, StoreError> {
        let attributes = &request.attributes;
        let mut pap = attributes.all(AttributeType::USER_PASSWORD);
        let mut chap = attributes.all(AttributeType::CHAP_PASSWORD);
        let (method, reason) = match (pap.next(), chap.next()) {
            _ if pap.next().is_some() || chap.next().is_some() => {
                (Method::None, Reason::AmbiguousCredentials)
            }
            (Some(_), Some(_)) => (Method::None, Reason::AmbiguousCredentials),
            (None, None) => (Method::None, Reason::NoCredentials),
            (Some(hidden), None) => (
                Method::Pap,
                pap::check(&self.hashes, store, request, hidden).await?,
            ),
            (None, Some(response)) => (Method::Chap, chap::check(store, request, response).await?),
        };
        Ok(match reason {
            Reason::Ok => Decision {
                outcome: Outcome::Accept(ReplyAttributes::new()),
                method,
                reason,
                identity: None,
                detail: None,
            },
            _ => Decision::reject(method, reason),
        })
    }
}
