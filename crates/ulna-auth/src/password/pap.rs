//! Checking a password that arrived in the clear.

use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{hash::HashChecker, nt_hash::nt_password_hash};
use crate::{Credential, CredentialStore, Reason, StoreError, Verdict};

pub(super) async fn check<S: CredentialStore>(
    hashes: &HashChecker,
    store: &S,
    user: &[u8],
    password: &Zeroizing<Vec<u8>>,
) -> Result<Verdict, StoreError> {
    let credential = store.lookup(user).await?;
    let known = credential.is_some();
    let Some(credential) = credential.or_else(|| store.decoy()) else {
        return Ok(Verdict::Wrong(Reason::UnknownUser));
    };
    let matches = match credential {
        Credential::Cleartext(expected) => expected.expose_secret().ct_eq(password).into(),
        Credential::NtHash(expected) => {
            nt_password_hash(password).is_some_and(|h| h.ct_eq(&expected[..]).into())
        }
        Credential::PasswordHash(hash) => hashes.matches(password.clone(), hash).await?,
    };
    Ok(if known {
        Verdict::right_if(matches)
    } else {
        Verdict::Wrong(Reason::UnknownUser)
    })
}
