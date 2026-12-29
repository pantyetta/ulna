//! PAP (RFC 2865 section 5.2).

use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use ulna_proto::{AttributeType, decrypt_user_password};

use super::hash::HashChecker;
use crate::{AccessRequest, Credential, CredentialStore, Reason, StoreError};

pub(super) async fn check<S: CredentialStore>(
    hashes: &HashChecker,
    store: &S,
    request: &AccessRequest<'_>,
    hidden: &[u8],
) -> Result<Reason, StoreError> {
    let Some(user) = request.attributes.first(AttributeType::USER_NAME) else {
        return Ok(Reason::NoUserName);
    };
    let Ok(password) = decrypt_user_password(hidden, request.secret, request.authenticator) else {
        return Ok(Reason::MalformedCredentials);
    };
    let credential = store.lookup(user).await?;
    let known = credential.is_some();
    let Some(credential) = credential.or_else(|| store.decoy()) else {
        return Ok(Reason::UnknownUser);
    };
    let matches = match credential {
        Credential::Cleartext(expected) => expected.expose_secret().ct_eq(&password).into(),
        Credential::PasswordHash(hash) => hashes.matches(password, hash).await?,
    };
    Ok(match (known, matches) {
        (false, _) => Reason::UnknownUser,
        (true, true) => Reason::Ok,
        (true, false) => Reason::WrongPassword,
    })
}
