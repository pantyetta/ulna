//! What a user presents, however it reached the server.

use ulna_proto::MAX_VALUE_LEN;
use zeroize::Zeroizing;

use crate::{Reason, VlanId};

pub struct Login {
    pub user: Vec<u8>,
    pub proof: Proof,
}

impl Login {
    /// For names that did not arrive in a RADIUS attribute, which would have
    /// limited their length.
    pub fn new(user: &[u8], proof: Proof) -> Result<Self, Reason> {
        if user.is_empty() {
            return Err(Reason::NoUserName);
        }
        if user.len() > MAX_VALUE_LEN {
            return Err(Reason::MalformedCredentials);
        }
        Ok(Self {
            user: user.to_vec(),
            proof,
        })
    }
}

pub enum Proof {
    Password(Zeroizing<Vec<u8>>),
    /// The MD5 of the identifier, the password and the challenge: CHAP, and
    /// EAP MD5-Challenge.
    Challenge {
        identifier: u8,
        challenge: Vec<u8>,
        response: [u8; 16],
    },
    MsChapV2(MsChapV2Response),
}

/// RFC 2759.
pub struct MsChapV2Response {
    /// As the user gave it to the algorithm; may begin with a domain.
    pub name: Vec<u8>,
    pub authenticator_challenge: [u8; 16],
    pub peer_challenge: [u8; 16],
    pub nt_response: [u8; 24],
}

/// What became of a [`Login`].
pub struct Checked {
    pub verdict: Verdict,
    /// Where to put the user. Only if the login was right.
    pub vlan: Option<VlanId>,
}

impl Checked {
    pub(crate) fn new(verdict: Verdict, vlan: Option<VlanId>) -> Self {
        let vlan = vlan.filter(|_| verdict.reason() == Reason::Ok);
        Self { verdict, vlan }
    }

    pub(crate) fn wrong(reason: Reason) -> Self {
        Self::new(Verdict::Wrong(reason), None)
    }
}

/// Whether a [`Login`] was right.
pub enum Verdict {
    /// MS-CHAP-V2 also proves the server to the user.
    Right(Option<MsChapV2Success>),
    Wrong(Reason),
}

impl Verdict {
    pub(crate) fn right_if(matches: bool) -> Self {
        if matches {
            Self::Right(None)
        } else {
            Self::Wrong(Reason::WrongPassword)
        }
    }

    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::Right(_) => Reason::Ok,
            Self::Wrong(reason) => *reason,
        }
    }
}

pub struct MsChapV2Success {
    /// "S=" and 40 hexadecimal digits.
    pub authenticator_response: String,
    /// The receive key of the server, then its send key (RFC 3079).
    pub session_key: Zeroizing<[u8; 32]>,
}
