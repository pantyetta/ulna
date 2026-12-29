//! What a user presents, however it reached the server.

use zeroize::Zeroizing;

pub struct Login {
    pub user: Vec<u8>,
    pub proof: Proof,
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
}
