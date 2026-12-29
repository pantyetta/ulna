//! EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2-02).

use ulna_auth::{Login, MsChapV2Response, Proof, Reason, Verdict};
use zeroize::Zeroizing;

use super::InnerStep;
use crate::{packet::TYPE_MSCHAPV2, random::random, refusal::Refusal};

const CHALLENGE: u8 = 1;
const RESPONSE: u8 = 2;
const SUCCESS: u8 = 3;
const FAILURE: u8 = 4;

/// Peer-Challenge, 8 reserved octets, NT-Response and Flags.
const RESPONSE_SIZE: u8 = 49;

/// How the server introduces itself. Peers do not check it.
const NAME: &[u8] = b"ulna";

pub(super) struct MsChapV2 {
    /// MS-CHAPv2-ID, the same in all packets.
    id: u8,
    state: State,
}

enum State {
    Challenged([u8; 16]),
    Checking,
    /// The peer is checking the proof of the server.
    Succeeding(Zeroizing<[u8; 32]>),
    /// The peer has been told.
    Failing(Reason),
}

impl MsChapV2 {
    pub fn start(id: u8, challenge: [u8; 16]) -> (Self, Vec<u8>) {
        let method = Self {
            id,
            state: State::Challenged(challenge),
        };
        let data = method.packet(CHALLENGE, &[&[16], &challenge[..], NAME].concat());
        (method, data)
    }

    /// MS-Length covers everything after the EAP Type.
    fn packet(&self, op_code: u8, data: &[u8]) -> Vec<u8> {
        let [high, low] = (4 + data.len() as u16).to_be_bytes();
        [&[op_code, self.id, high, low], data].concat()
    }

    pub fn failing(&self) -> Option<Reason> {
        match self.state {
            State::Failing(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn respond(&mut self, user: &[u8], data: &[u8]) -> Result<InnerStep, Refusal> {
        let op_code = data.first().copied();
        match std::mem::replace(&mut self.state, State::Checking) {
            State::Challenged(challenge) if op_code == Some(RESPONSE) => {
                let Some(response) = self.parse(data, challenge) else {
                    return Err(Refusal::new(
                        Reason::MalformedCredentials,
                        "malformed MS-CHAP-V2 response",
                    ));
                };
                Login::new(user, Proof::MsChapV2(response))
                    .map(InnerStep::Check)
                    .map_err(|reason| Refusal::new(reason, "unusable inner identity"))
            }
            State::Succeeding(key) if op_code == Some(SUCCESS) => Ok(InnerStep::Success(Some(key))),
            State::Succeeding(_) => Err(Refusal::new(
                Reason::MethodRefused,
                "the peer did not accept the proof of the server",
            )),
            // Whatever the peer says, the outcome is the same.
            State::Failing(reason) => Err(Refusal::new(reason, "")),
            State::Challenged(_) | State::Checking => Err(Refusal::new(
                Reason::InvalidEapPacket,
                "unexpected MS-CHAP-V2 packet",
            )),
        }
    }

    fn parse(&self, data: &[u8], authenticator_challenge: [u8; 16]) -> Option<MsChapV2Response> {
        let (&[_, id, _, _, size], rest) = data.split_first_chunk::<5>()?;
        if id != self.id || size != RESPONSE_SIZE {
            return None;
        }
        let (peer_challenge, rest) = rest.split_first_chunk::<16>()?;
        let (_reserved, rest) = rest.split_first_chunk::<8>()?;
        let (nt_response, rest) = rest.split_first_chunk::<24>()?;
        let (_flags, name) = rest.split_first()?;
        Some(MsChapV2Response {
            name: name.to_vec(),
            authenticator_challenge,
            peer_challenge: *peer_challenge,
            nt_response: *nt_response,
        })
    }

    pub fn checked(&mut self, verdict: Verdict) -> Result<InnerStep, Refusal> {
        let (op_code, message) = match verdict {
            Verdict::Right(Some(success)) => {
                self.state = State::Succeeding(success.session_key);
                (SUCCESS, format!("{} M=OK", success.authenticator_response))
            }
            Verdict::Right(None) => {
                return Err(Refusal::new(
                    Reason::IncompatiblePassword,
                    "no MS-CHAP-V2 proof",
                ));
            }
            Verdict::Wrong(reason) => {
                self.state = State::Failing(reason);
                // Authentication failure, without a retry, and without saying
                // whether the user exists. The new challenge goes unused.
                let challenge: String = (random::<16>()?.iter())
                    .map(|octet| format!("{octet:02X}"))
                    .collect();
                let message = format!("E=691 R=0 C={challenge} V=3 M=Authentication failed");
                (FAILURE, message)
            }
        };
        Ok(InnerStep::Request(
            TYPE_MSCHAPV2,
            self.packet(op_code, message.as_bytes()),
        ))
    }
}
