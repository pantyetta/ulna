//! Checking a CHAP response (RFC 2865 section 2.2).

use md5::{Digest, Md5};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;

use crate::{Credential, Reason, Verdict};

pub(super) fn check(
    credential: Option<&Credential>,
    identifier: u8,
    challenge: &[u8],
    response: &[u8; 16],
) -> Verdict {
    match credential {
        None => Verdict::Wrong(Reason::UnknownUser),
        // RFC 2865 section 2.2: reject.
        Some(Credential::PasswordHash(_) | Credential::NtHash(_)) => {
            Verdict::Wrong(Reason::IncompatiblePassword)
        }
        Some(Credential::Cleartext(password)) => {
            let password = password.expose_secret();
            Verdict::right_if(matches(password, identifier, challenge, response))
        }
    }
}

pub(crate) fn matches(
    password: &[u8],
    identifier: u8,
    challenge: &[u8],
    response: &[u8; 16],
) -> bool {
    let expected = Md5::new()
        .chain_update([identifier])
        .chain_update(password)
        .chain_update(challenge)
        .finalize();
    expected.as_slice().ct_eq(response).into()
}
