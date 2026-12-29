//! The authentication inside the tunnel (RFC 5281 section 11).

use ulna_auth::{Login, Method, MsChapV2Response, Proof, Reason, Verdict};
use ulna_proto::AttributeType;
use zeroize::Zeroizing;

use super::avp::{self, Avp};
use crate::{
    inner::{InnerEap, InnerStep, InnerType},
    packet::{self, Response},
    refusal::Refusal,
};

/// MS-CHAP-V2 is common; MD5-Challenge is what RFC 5281 section 11.4 requires.
const INNER_EAP: &[InnerType] = &[InnerType::MsChapV2, InnerType::Md5Challenge];

/// RFC 2548.
const VENDOR_MICROSOFT: u32 = 311;
const MS_CHAP_CHALLENGE: u32 = 11;
const MS_CHAP2_RESPONSE: u32 = 25;
const MS_CHAP2_SUCCESS: u32 = 26;

pub(super) struct Phase2 {
    /// For CHAP and MS-CHAP-V2: the challenge, then the identifier.
    implicit_challenge: [u8; 17],
    state: State,
    user: Vec<u8>,
    label: Method,
}

enum State {
    /// The peer chooses the method.
    Start,
    Eap {
        eap: InnerEap,
        /// Of the last request.
        identifier: u8,
    },
    /// The caller is checking a login that did not come through EAP.
    Checking,
    /// The peer is checking the proof of the server.
    Confirming,
}

pub(super) enum Phase2Step {
    /// AVPs for the peer.
    Send(Vec<u8>),
    Check(Login),
    Success,
}

/// The AVPs that are understood.
#[derive(Default)]
struct Received<'a> {
    user_name: Option<&'a [u8]>,
    user_password: Option<&'a [u8]>,
    chap_password: Option<&'a [u8]>,
    chap_challenge: Option<&'a [u8]>,
    ms_chap_challenge: Option<&'a [u8]>,
    ms_chap2_response: Option<&'a [u8]>,
    eap_message: Option<&'a [u8]>,
}

impl<'a> Received<'a> {
    fn read(avps: Vec<Avp<'a>>) -> Result<Self, Refusal> {
        let mut received = Self::default();
        for avp in avps {
            let Some(place) = received.place(&avp) else {
                if avp.mandatory {
                    // RFC 5281 section 10.1: fail the negotiation.
                    let Avp { code, vendor, .. } = avp;
                    let detail = format!("unsupported mandatory AVP {code} of vendor {vendor}");
                    return refuse(Reason::UnsupportedMethod, detail);
                }
                continue;
            };
            if place.replace(avp.data).is_some() {
                return refuse(Reason::MalformedCredentials, "an AVP appears twice");
            }
        }
        Ok(received)
    }

    fn place(&mut self, avp: &Avp<'_>) -> Option<&mut Option<&'a [u8]>> {
        match (avp.vendor, avp.code) {
            (0, code) => match AttributeType(u8::try_from(code).ok()?) {
                AttributeType::USER_NAME => Some(&mut self.user_name),
                AttributeType::USER_PASSWORD => Some(&mut self.user_password),
                AttributeType::CHAP_PASSWORD => Some(&mut self.chap_password),
                AttributeType::CHAP_CHALLENGE => Some(&mut self.chap_challenge),
                AttributeType::EAP_MESSAGE => Some(&mut self.eap_message),
                _ => None,
            },
            (VENDOR_MICROSOFT, MS_CHAP_CHALLENGE) => Some(&mut self.ms_chap_challenge),
            (VENDOR_MICROSOFT, MS_CHAP2_RESPONSE) => Some(&mut self.ms_chap2_response),
            _ => None,
        }
    }
}

impl Phase2 {
    pub fn new(implicit_challenge: [u8; 17]) -> Self {
        Self {
            implicit_challenge,
            state: State::Start,
            user: Vec::new(),
            label: Method::EapTtls,
        }
    }

    pub fn label(&self) -> Method {
        self.label
    }

    /// Who the peer claims to be. Empty until it has said so.
    pub fn user(&self) -> &[u8] {
        &self.user
    }

    pub fn failing(&self) -> Option<Reason> {
        match &self.state {
            State::Eap { eap, .. } => eap.failing(),
            _ => None,
        }
    }

    pub fn receive(&mut self, plaintext: &[u8]) -> Result<Phase2Step, Refusal> {
        let Some(avps) = avp::parse(plaintext) else {
            return refuse(Reason::MalformedCredentials, "malformed AVP");
        };
        // First of all, so that the records name even those who are refused.
        let user_name = u32::from(AttributeType::USER_NAME.0);
        if let Some(avp) = (avps.iter()).find(|a| (a.vendor, a.code) == (0, user_name)) {
            self.user = avp.data.to_vec();
        }
        let received = Received::read(avps)?;
        let credentials = (
            received.user_password,
            received.chap_password,
            received.ms_chap2_response,
            received.eap_message,
        );
        match (&self.state, credentials) {
            (State::Start | State::Eap { .. }, (None, None, None, Some(message))) => {
                self.eap(message)
            }
            (State::Start, (Some(password), None, None, None)) => {
                self.label = Method::EapTtlsPap;
                self.check(Proof::Password(unpad(password)))
            }
            (State::Start, (None, Some(password), None, None)) => {
                self.label = Method::EapTtlsChap;
                let proof = self.chap(password, received.chap_challenge)?;
                self.check(proof)
            }
            (State::Start, (None, None, Some(response), None)) => {
                self.label = Method::EapTtlsMsChapV2;
                let proof = self.ms_chap2(response, received.ms_chap_challenge)?;
                self.check(proof)
            }
            (State::Start, (None, None, None, None)) => {
                refuse(Reason::NoCredentials, "no credentials in the tunnel")
            }
            (State::Start, _) => refuse(
                Reason::AmbiguousCredentials,
                "several inner methods at once",
            ),
            _ => refuse(Reason::MalformedCredentials, "unexpected AVPs"),
        }
    }

    /// The peer answered without any data.
    pub fn acknowledged(&self) -> Result<Phase2Step, Refusal> {
        match self.state {
            // RFC 5281 section 11.2.4: it has accepted the proof.
            State::Confirming => Ok(Phase2Step::Success),
            // RFC 9427 section 2.4.1: a tunnel alone proves nothing.
            _ => refuse(
                Reason::NoCredentials,
                "the peer did not authenticate inside the tunnel",
            ),
        }
    }

    pub fn checked(&mut self, verdict: Verdict) -> Result<Phase2Step, Refusal> {
        if let State::Eap { eap, .. } = &mut self.state {
            let step = eap.checked(verdict)?;
            return Ok(self.eap_step(step));
        }
        match verdict {
            Verdict::Wrong(reason) => refuse(reason, ""),
            Verdict::Right(None) => Ok(Phase2Step::Success),
            Verdict::Right(Some(success)) => {
                self.state = State::Confirming;
                let [.., identifier] = self.implicit_challenge;
                let proof = success.authenticator_response;
                let data = [&[identifier], proof.as_bytes()].concat();
                Ok(Phase2Step::Send(avp::encode(
                    MS_CHAP2_SUCCESS,
                    VENDOR_MICROSOFT,
                    &data,
                )))
            }
        }
    }

    fn check(&mut self, proof: Proof) -> Result<Phase2Step, Refusal> {
        self.state = State::Checking;
        Login::new(&self.user, proof)
            .map(Phase2Step::Check)
            .map_err(|reason| Refusal::new(reason, "unusable User-Name in the tunnel"))
    }

    /// RFC 5281 section 11.1: a peer that could choose the challenge could
    /// replay a response it has overheard.
    fn verify_challenge(&self, challenge: Option<&[u8]>, id: u8) -> Result<[u8; 16], Refusal> {
        let [expected @ .., expected_id] = self.implicit_challenge;
        if challenge != Some(&expected) || id != expected_id {
            return refuse(
                Reason::MalformedCredentials,
                "the challenge does not belong to this tunnel",
            );
        }
        Ok(expected)
    }

    /// RFC 5281 section 11.2.2.
    fn chap(&self, password: &[u8], challenge: Option<&[u8]>) -> Result<Proof, Refusal> {
        let parts = password
            .split_first()
            .and_then(|(&id, response)| Some((id, response.try_into().ok()?)));
        let Some((identifier, response)) = parts else {
            return refuse(Reason::MalformedCredentials, "malformed CHAP-Password");
        };
        Ok(Proof::Challenge {
            identifier,
            challenge: self.verify_challenge(challenge, identifier)?.to_vec(),
            response,
        })
    }

    /// RFC 5281 section 11.2.4, with the format of RFC 2548 section 2.3.2.
    fn ms_chap2(&self, response: &[u8], challenge: Option<&[u8]>) -> Result<Proof, Refusal> {
        let parts = response
            .split_first_chunk::<2>()
            .and_then(|(&[id, _flags], rest)| {
                let (peer_challenge, rest) = rest.split_first_chunk::<16>()?;
                let (_reserved, nt_response) = rest.split_first_chunk::<8>()?;
                Some((id, *peer_challenge, nt_response.try_into().ok()?))
            });
        let Some((id, peer_challenge, nt_response)) = parts else {
            return refuse(Reason::MalformedCredentials, "malformed MS-CHAP2-Response");
        };
        Ok(Proof::MsChapV2(MsChapV2Response {
            name: self.user.clone(),
            authenticator_challenge: self.verify_challenge(challenge, id)?,
            peer_challenge,
            nt_response,
        }))
    }

    fn eap(&mut self, message: &[u8]) -> Result<Phase2Step, Refusal> {
        let Some(response) = Response::parse(message) else {
            return refuse(Reason::InvalidEapPacket, "malformed inner EAP packet");
        };
        // The peer sends its Identity unasked, with an identifier of its own.
        let (mut eap, expected) = match std::mem::replace(&mut self.state, State::Checking) {
            State::Eap { eap, identifier } => (eap, identifier),
            _ => (InnerEap::new(INNER_EAP), response.identifier),
        };
        if response.identifier != expected {
            return refuse(Reason::InvalidEapPacket, "wrong inner EAP identifier");
        }
        let step = eap.respond(&response);
        self.user = eap.user().to_vec();
        self.label = match eap.method() {
            None => Method::EapTtls,
            Some(InnerType::Md5Challenge) => Method::EapTtlsEapMd5,
            Some(InnerType::MsChapV2) => Method::EapTtlsEapMsChapV2,
        };
        self.state = State::Eap {
            eap,
            identifier: expected,
        };
        Ok(self.eap_step(step?))
    }

    fn eap_step(&mut self, step: InnerStep) -> Phase2Step {
        match step {
            InnerStep::Request(kind, data) => {
                let mut next = 0;
                if let State::Eap { identifier, .. } = &mut self.state {
                    *identifier = identifier.wrapping_add(1);
                    next = *identifier;
                }
                let code = u32::from(AttributeType::EAP_MESSAGE.0);
                let request = packet::request(next, kind, &data);
                Phase2Step::Send(avp::encode(code, 0, &request))
            }
            InnerStep::Check(login) => Phase2Step::Check(login),
            // EAP-TTLSv0 has no use for the inner keys.
            InnerStep::Success(_) => Phase2Step::Success,
        }
    }
}

fn refuse<T>(reason: Reason, detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(reason, detail))
}

/// RFC 5281 section 11.2.5: peers pad the password to hide its length.
fn unpad(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = password.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    Zeroizing::new(password.get(..length).unwrap_or_default().to_vec())
}
