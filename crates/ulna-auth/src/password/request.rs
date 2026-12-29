//! Reading a login from the attributes of an Access-Request.

use ulna_proto::{AttributeType, decrypt_user_password};

use crate::{AccessRequest, Login, Method, Proof, Reason};

/// RFC 2865 section 5.40: the attribute is at least 7 octets long.
const MIN_CHAP_CHALLENGE: usize = 5;

/// The method, and the login unless the request makes no sense.
pub(super) fn login(request: &AccessRequest<'_>) -> (Method, Result<Login, Reason>) {
    let mut pap = request.attributes.all(AttributeType::USER_PASSWORD);
    let mut chap = request.attributes.all(AttributeType::CHAP_PASSWORD);
    let (method, proof) = match (pap.next(), chap.next()) {
        _ if pap.next().is_some() || chap.next().is_some() => {
            return (Method::None, Err(Reason::AmbiguousCredentials));
        }
        (Some(_), Some(_)) => return (Method::None, Err(Reason::AmbiguousCredentials)),
        (None, None) => return (Method::None, Err(Reason::NoCredentials)),
        (Some(hidden), None) => (Method::Pap, password(request, hidden)),
        (None, Some(response)) => (Method::Chap, challenge(request, response)),
    };
    let Some(user) = request.attributes.first(AttributeType::USER_NAME) else {
        return (method, Err(Reason::NoUserName));
    };
    let login = proof
        .ok_or(Reason::MalformedCredentials)
        .map(|proof| Login {
            user: user.to_vec(),
            proof,
        });
    (method, login)
}

fn password(request: &AccessRequest<'_>, hidden: &[u8]) -> Option<Proof> {
    decrypt_user_password(hidden, request.secret, request.authenticator)
        .ok()
        .map(Proof::Password)
}

fn challenge(request: &AccessRequest<'_>, chap_password: &[u8]) -> Option<Proof> {
    let (&identifier, response) = chap_password.split_first()?;
    let challenge = match request.attributes.first(AttributeType::CHAP_CHALLENGE) {
        Some(c) if c.len() < MIN_CHAP_CHALLENGE => return None,
        Some(c) => c,
        None => request.authenticator,
    };
    Some(Proof::Challenge {
        identifier,
        challenge: challenge.to_vec(),
        response: response.try_into().ok()?,
    })
}
