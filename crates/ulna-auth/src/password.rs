//! Checking passwords (design 0003).

pub(crate) mod chap;
mod ms_chap;
mod mschapv2;
mod nt_hash;
pub(crate) mod request;

use subtle::ConstantTimeEq;

pub use self::request::carries_password;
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

/// Decides a request that carries a password in its own attributes.
pub async fn authenticate_user<S: CredentialStore>(
    store: &S,
    request: &AccessRequest<'_>,
) -> Result<Decision, AuthError> {
    let (method, login) = request::login(request);
    let Checked { verdict, vlan } = match login {
        Ok(login) => check_login(store, &login).await?,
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

pub async fn check_login<S: CredentialStore>(
    store: &S,
    login: &Login,
) -> Result<Checked, StoreError> {
    let user = match store.lookup(&login.user).await {
        Err(StoreError::InvalidEntry) => return Ok(Checked::wrong(Reason::InvalidEntry)),
        Ok(None) => return Ok(Checked::wrong(Reason::UnknownUser)),
        Ok(Some(user)) => user,
        Err(error) => return Err(error),
    };
    let password = user.password.expose();
    let verdict = match &login.proof {
        Proof::Password(given) => {
            Verdict::right_if(password.as_bytes().ct_eq(given.as_slice()).into())
        }
        Proof::Challenge {
            identifier,
            challenge,
            response,
        } => Verdict::right_if(chap::matches(
            password.as_bytes(),
            *identifier,
            challenge,
            response,
        )),
        Proof::MsChapV2(response) => mschapv2::check(password, response),
    };
    Ok(Checked::new(verdict, user.vlan))
}
