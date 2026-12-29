//! The attributes that carry MS-CHAP-V2 (RFC 2548).

use ulna_proto::{AttributeType, Attributes, MICROSOFT, encrypt_mppe_keys, vendor_value};

use crate::{AccessRequest, AuthError, MsChapV2Response, MsChapV2Success, ReplyAttributes};

const RESPONSE_V1: u8 = 1;
const ERROR: u8 = 2;
const ENCRYPTION_POLICY: u8 = 7;
const ENCRYPTION_TYPES: u8 = 8;
const CHALLENGE: u8 = 11;
const RESPONSE_V2: u8 = 25;
const SUCCESS: u8 = 26;

/// Whether to encrypt is up to the client.
const ENCRYPTION_ALLOWED: u32 = 1;
/// Not the 40 bits that others also allow.
const RC4_128_BIT: u32 = 4;

pub(super) fn v1_responses<'a>(
    attributes: &Attributes<'a>,
) -> impl Iterator<Item = &'a [u8]> + use<'a> {
    attributes.vendor(MICROSOFT, RESPONSE_V1)
}

pub(super) fn v2_responses<'a>(
    attributes: &Attributes<'a>,
) -> impl Iterator<Item = &'a [u8]> + use<'a> {
    attributes.vendor(MICROSOFT, RESPONSE_V2)
}

/// RFC 2548 section 2.3.2.
pub(super) fn parse(attributes: &Attributes<'_>, response: &[u8]) -> Option<MsChapV2Response> {
    let (_ident_and_flags, rest) = response.split_first_chunk::<2>()?;
    let (peer_challenge, rest) = rest.split_first_chunk::<16>()?;
    let (_reserved, nt_response) = rest.split_first_chunk::<8>()?;
    Some(MsChapV2Response {
        name: attributes.first(AttributeType::USER_NAME)?.to_vec(),
        authenticator_challenge: attributes
            .vendor(MICROSOFT, CHALLENGE)
            .next()?
            .try_into()
            .ok()?,
        peer_challenge: *peer_challenge,
        nt_response: nt_response.try_into().ok()?,
    })
}

/// Proves the server to the user, and gives the client the keys for MPPE.
pub(super) fn accept(
    request: &AccessRequest<'_>,
    success: &MsChapV2Success,
) -> Result<ReplyAttributes, AuthError> {
    let proof = [&[ident(request)], success.authenticator_response.as_bytes()].concat();
    let (receive, send) = success.session_key.split_at(16);
    let keys = encrypt_mppe_keys(
        receive,
        send,
        request.secret,
        request.authenticator,
        random()?,
    );
    let mut values = vec![
        vendor_value(MICROSOFT, SUCCESS, &proof),
        integer(ENCRYPTION_POLICY, ENCRYPTION_ALLOWED),
        integer(ENCRYPTION_TYPES, RC4_128_BIT),
    ];
    values.extend(keys);
    Ok(values
        .into_iter()
        .map(|value| (AttributeType::VENDOR_SPECIFIC, value))
        .collect())
}

/// RFC 2759 section 6: authentication failure, without a retry, and without
/// saying whether the user exists. The new challenge goes unused.
pub(super) fn reject(request: &AccessRequest<'_>) -> Result<ReplyAttributes, AuthError> {
    let challenge: String = (random::<16>()?.iter())
        .map(|octet| format!("{octet:02X}"))
        .collect();
    let message = format!("E=691 R=0 C={challenge} V=3 M=Authentication failed");
    let error = [&[ident(request)], message.as_bytes()].concat();
    Ok(vec![(
        AttributeType::VENDOR_SPECIFIC,
        vendor_value(MICROSOFT, ERROR, &error),
    )])
}

/// Lets the user match the reply with the response.
fn ident(request: &AccessRequest<'_>) -> u8 {
    v2_responses(&request.attributes)
        .next()
        .and_then(|response| response.first().copied())
        .unwrap_or(0)
}

fn integer(kind: u8, value: u32) -> Vec<u8> {
    vendor_value(MICROSOFT, kind, &value.to_be_bytes())
}

fn random<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut octets = [0; N];
    getrandom::fill(&mut octets).map_err(AuthError::Random)?;
    Ok(octets)
}
