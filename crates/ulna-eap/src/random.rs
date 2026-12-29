//! Challenges and nonces.

use ulna_auth::Reason;

use crate::refusal::Refusal;

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Refusal> {
    let mut octets = [0; N];
    match getrandom::fill(&mut octets) {
        Ok(()) => Ok(octets),
        Err(e) => Err(Refusal::new(
            Reason::TlsFailed,
            format!("no random numbers: {e}"),
        )),
    }
}
