//! Checking passwords (design 0003).

pub(crate) mod chap;
mod hash;
mod ms_chap;
mod mschapv2;
mod nt_hash;
mod pap;
pub(crate) mod request;
mod workspace;

use self::hash::HashChecker;
pub use self::{hash::hash_password, nt_hash::nt_hash, request::carries_password};
use crate::{
    AccessRequest, Checked, CredentialStore, Decision, Login, Method, Outcome, Proof, Reason,
    ReplyAttributes, StoreError, Verdict,
};

/// The server cannot tell. The request gets no reply.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("no random numbers: {0}")]
    Random(getrandom::Error),
}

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
    ) -> Result<Decision, AuthError> {
        let (method, login) = request::login(request);
        let Checked { verdict, vlan } = match login {
            Ok(login) => self.check(store, &login).await?,
            Err(reason) => Checked::wrong(reason),
        };
        let reason = verdict.reason();
        let outcome = match verdict {
            Verdict::Right(None) => Outcome::Accept(ReplyAttributes::new()),
            Verdict::Right(Some(success)) => Outcome::Accept(ms_chap::accept(request, &success)?),
            Verdict::Wrong(_) if method == Method::MsChapV2 => {
                Outcome::Reject(ms_chap::reject(request)?)
            }
            Verdict::Wrong(_) => Outcome::Reject(ReplyAttributes::new()),
        };
        Ok(Decision {
            outcome,
            method,
            reason,
            vlan,
            identity: None,
            detail: None,
        })
    }

    pub async fn check<S: CredentialStore>(
        &self,
        store: &S,
        login: &Login,
    ) -> Result<Checked, StoreError> {
        let user = match store.lookup(&login.user).await {
            Err(StoreError::InvalidEntry) => return Ok(Checked::wrong(Reason::InvalidEntry)),
            user => user?,
        };
        let vlan = user.as_ref().and_then(|u| u.vlan);
        let credential = user.map(|u| u.credential);
        let verdict = match &login.proof {
            Proof::Password(password) => {
                pap::check(&self.hashes, credential, || store.decoy(), password).await?
            }
            Proof::Challenge {
                identifier,
                challenge,
                response,
            } => chap::check(credential.as_ref(), *identifier, challenge, response),
            Proof::MsChapV2(response) => mschapv2::check(credential.as_ref(), response),
        };
        Ok(Checked::new(verdict, vlan))
    }
}
