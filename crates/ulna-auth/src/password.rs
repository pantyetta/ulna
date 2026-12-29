//! Checking passwords (design 0003).

pub(crate) mod chap;
mod hash;
mod mschapv2;
mod nt_hash;
mod pap;
pub(crate) mod request;

use self::hash::HashChecker;
pub use self::{hash::hash_password, nt_hash::nt_hash};
use crate::{
    AccessRequest, CredentialStore, Decision, Login, Outcome, Proof, Reason, ReplyAttributes,
    StoreError, Verdict,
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

    /// Decides a request that carries a password in its own attributes.
    pub async fn authenticate<S: CredentialStore>(
        &self,
        store: &S,
        request: &AccessRequest<'_>,
    ) -> Result<Decision, StoreError> {
        let (method, login) = request::login(request);
        let reason = match login {
            Ok(login) => self.check(store, &login).await?.reason(),
            Err(reason) => reason,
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

    pub async fn check<S: CredentialStore>(
        &self,
        store: &S,
        login: &Login,
    ) -> Result<Verdict, StoreError> {
        match &login.proof {
            Proof::Password(password) => {
                pap::check(&self.hashes, store, &login.user, password).await
            }
            Proof::Challenge {
                identifier,
                challenge,
                response,
            } => chap::check(store, &login.user, *identifier, challenge, response).await,
            Proof::MsChapV2(response) => mschapv2::check(store, &login.user, response).await,
        }
    }
}
