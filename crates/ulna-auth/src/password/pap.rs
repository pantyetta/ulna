//! Checking a password that arrived in the clear.

use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::hash::HashChecker;
use crate::{Credential, CredentialStore, Reason, StoreError};

pub(super) async fn check<S: CredentialStore>(
    hashes: &HashChecker,
    store: &S,
    user: &[u8],
    password: &Zeroizing<Vec<u8>>,
) -> Result<Reason, StoreError> {
    let credential = store.lookup(user).await?;
    let known = credential.is_some();
    let Some(credential) = credential.or_else(|| store.decoy()) else {
        return Ok(Reason::UnknownUser);
    };
    let matches = match credential {
        Credential::Cleartext(expected) => expected.expose_secret().ct_eq(password).into(),
        Credential::PasswordHash(hash) => hashes.matches(password.clone(), hash).await?,
    };
    Ok(match (known, matches) {
        (false, _) => Reason::UnknownUser,
        (true, true) => Reason::Ok,
        (true, false) => Reason::WrongPassword,
    })
}
