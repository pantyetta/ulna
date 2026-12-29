//! Reading a login from the attributes of an Access-Request.

use ulna_proto::{AttributeType, Attributes, decrypt_user_password};

use super::ms_chap;
use crate::{AccessRequest, Login, Method, Proof, Reason};

/// RFC 2865 section 5.40: the attribute is at least 7 octets long.
const MIN_CHAP_CHALLENGE: usize = 5;

/// What a request presents, one item for each attribute.
fn credentials<'a>(
    attributes: &Attributes<'a>,
) -> impl Iterator<Item = (Method, &'a [u8])> + use<'a> {
    let pap = attributes.all(AttributeType::USER_PASSWORD);
    let chap = attributes.all(AttributeType::CHAP_PASSWORD);
    let v1 = ms_chap::v1_responses(attributes);
    let v2 = ms_chap::v2_responses(attributes);
    (pap.map(|value| (Method::Pap, value)))
        .chain(chap.map(|value| (Method::Chap, value)))
        .chain(v1.map(|value| (Method::MsChap, value)))
        .chain(v2.map(|value| (Method::MsChapV2, value)))
}

/// Whether a request has a password, or a response made from one, outside EAP.
#[must_use]
pub fn carries_password(attributes: &Attributes<'_>) -> bool {
    credentials(attributes).next().is_some()
}

/// The method, and the login unless the request makes no sense.
pub(crate) fn login(request: &AccessRequest<'_>) -> (Method, Result<Login, Reason>) {
    let mut credentials = credentials(&request.attributes);
    let (method, value) = match (credentials.next(), credentials.next()) {
        (None, _) => return (Method::None, Err(Reason::NoCredentials)),
        (Some(_), Some(_)) => return (Method::None, Err(Reason::AmbiguousCredentials)),
        (Some(credential), None) => credential,
    };
    let proof = match method {
        Method::Pap => password(request, value),
        Method::Chap => challenge(request, value),
        Method::MsChapV2 => ms_chap::parse(&request.attributes, value).map(Proof::MsChapV2),
        _ => return (method, Err(Reason::UnsupportedMethod)),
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
