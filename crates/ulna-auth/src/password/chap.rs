//! CHAP (RFC 2865 sections 2.2 and 5.3).

use md5::{Digest, Md5};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use ulna_proto::AttributeType;

use crate::{AccessRequest, Credential, CredentialStore, Reason, StoreError};

/// RFC 2865 section 5.40: the attribute is at least 7 octets long.
const MIN_CHAP_CHALLENGE: usize = 5;

pub(super) async fn check<S: CredentialStore>(
    store: &S,
    request: &AccessRequest<'_>,
    chap_password: &[u8],
) -> Result<Reason, StoreError> {
    let Some(user) = request.attributes.first(AttributeType::USER_NAME) else {
        return Ok(Reason::NoUserName);
    };
    let challenge = match request.attributes.first(AttributeType::CHAP_CHALLENGE) {
        Some(c) if c.len() < MIN_CHAP_CHALLENGE => return Ok(Reason::MalformedCredentials),
        Some(c) => c,
        None => request.authenticator,
    };
    let Some((identifier, response)) = chap_password
        .split_at_checked(1)
        .filter(|(_, r)| r.len() == 16)
    else {
        return Ok(Reason::MalformedCredentials);
    };
    Ok(match store.lookup(user).await? {
        None => Reason::UnknownUser,
        // RFC 2865 section 2.2: reject.
        Some(Credential::PasswordHash(_)) => Reason::CleartextRequired,
        Some(Credential::Cleartext(password)) => {
            let expected = Md5::new()
                .chain_update(identifier)
                .chain_update(password.expose_secret())
                .chain_update(challenge)
                .finalize();
            if expected.as_slice().ct_eq(response).into() {
                Reason::Ok
            } else {
                Reason::WrongPassword
            }
        }
    })
}
