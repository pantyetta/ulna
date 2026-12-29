//! The authentication inside the tunnel (RFC 5281 section 11).

use ulna_auth::{Login, Method, Proof, Reason};
use ulna_proto::{AttributeType, MAX_VALUE_LEN};
use zeroize::Zeroizing;

use super::avp::{self, Avp};
use crate::packet::{self, Response, TYPE_IDENTITY, TYPE_MD5_CHALLENGE, TYPE_NAK};

pub(super) struct Inner {
    /// For CHAP: the challenge, then the identifier.
    implicit_challenge: [u8; 17],
    md5: Option<Md5Challenge>,
    label: Method,
}

/// EAP MD5-Challenge (RFC 3748 section 5.4), sent and not yet answered.
struct Md5Challenge {
    user: Vec<u8>,
    identifier: u8,
    challenge: [u8; 16],
}

pub(super) enum InnerStep {
    /// AVPs for the peer.
    Send(Vec<u8>),
    Check(Login),
}

/// Why the authentication failed, and more for the log.
pub(super) struct Refusal(pub Reason, pub String);

fn refuse<T>(reason: Reason, detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(reason, detail.into()))
}

/// The AVPs that are understood.
#[derive(Default)]
struct Received<'a> {
    user_name: Option<&'a [u8]>,
    user_password: Option<&'a [u8]>,
    chap_password: Option<&'a [u8]>,
    chap_challenge: Option<&'a [u8]>,
    eap_message: Option<&'a [u8]>,
}

impl<'a> Received<'a> {
    fn read(plaintext: &'a [u8]) -> Result<Self, Refusal> {
        let Some(avps) = avp::parse(plaintext) else {
            return refuse(Reason::MalformedCredentials, "malformed AVP");
        };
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
        if avp.vendor != 0 {
            return None;
        }
        match AttributeType(u8::try_from(avp.code).ok()?) {
            AttributeType::USER_NAME => Some(&mut self.user_name),
            AttributeType::USER_PASSWORD => Some(&mut self.user_password),
            AttributeType::CHAP_PASSWORD => Some(&mut self.chap_password),
            AttributeType::CHAP_CHALLENGE => Some(&mut self.chap_challenge),
            AttributeType::EAP_MESSAGE => Some(&mut self.eap_message),
            _ => None,
        }
    }
}

impl Inner {
    pub fn new(implicit_challenge: [u8; 17]) -> Self {
        Self {
            implicit_challenge,
            md5: None,
            label: Method::EapTtls,
        }
    }

    pub fn label(&self) -> Method {
        self.label
    }

    pub fn receive(&mut self, plaintext: &[u8]) -> Result<InnerStep, Refusal> {
        let received = Received::read(plaintext)?;
        match (
            received.user_password,
            received.chap_password,
            received.eap_message,
        ) {
            (None, None, Some(message)) => self.eap(message),
            // Once inner EAP has begun, nothing else may take its place.
            _ if self.md5.is_some() => {
                refuse(Reason::MalformedCredentials, "expected an inner EAP packet")
            }
            (Some(password), None, None) => {
                self.label = Method::EapTtlsPap;
                login(received.user_name, Proof::Password(unpad(password)))
            }
            (None, Some(password), None) => {
                self.label = Method::EapTtlsChap;
                let proof = self.chap(password, received.chap_challenge)?;
                login(received.user_name, proof)
            }
            (None, None, None) => refuse(Reason::NoCredentials, "no credentials in the tunnel"),
            _ => refuse(
                Reason::AmbiguousCredentials,
                "several inner methods at once",
            ),
        }
    }

    /// RFC 5281 section 11.2.2: a peer that could choose the challenge could
    /// replay a response it has overheard.
    fn chap(&self, password: &[u8], challenge: Option<&[u8]>) -> Result<Proof, Refusal> {
        let [expected @ .., expected_identifier] = &self.implicit_challenge;
        let parts = password
            .split_first()
            .and_then(|(&id, response)| Some((id, response.try_into().ok()?)));
        let Some((identifier, response)) = parts else {
            return refuse(Reason::MalformedCredentials, "malformed CHAP-Password");
        };
        if challenge != Some(expected) || identifier != *expected_identifier {
            return refuse(
                Reason::MalformedCredentials,
                "the CHAP challenge does not belong to this tunnel",
            );
        }
        Ok(Proof::Challenge {
            identifier,
            challenge: expected.to_vec(),
            response,
        })
    }

    fn eap(&mut self, message: &[u8]) -> Result<InnerStep, Refusal> {
        self.label = Method::EapTtlsMd5;
        let Some(response) = Response::parse(message) else {
            return refuse(Reason::InvalidEapPacket, "malformed inner EAP packet");
        };
        match (self.md5.take(), response.kind) {
            (None, TYPE_IDENTITY) => self.challenge(&response),
            (Some(sent), TYPE_MD5_CHALLENGE) if response.identifier == sent.identifier => {
                // Value-Size, the value, then an optional name.
                let answer = (response.data.split_first())
                    .filter(|(size, _)| **size == 16)
                    .and_then(|(_, rest)| rest.first_chunk::<16>());
                let Some(answer) = answer else {
                    return refuse(Reason::MalformedCredentials, "malformed MD5 response");
                };
                login(
                    Some(&sent.user),
                    Proof::Challenge {
                        identifier: sent.identifier,
                        challenge: sent.challenge.to_vec(),
                        response: *answer,
                    },
                )
            }
            (Some(_), TYPE_NAK) => {
                let detail = format!("the peer asked for inner EAP types {:?}", response.data);
                refuse(Reason::MethodRefused, detail)
            }
            _ => refuse(Reason::InvalidEapPacket, "unexpected inner EAP packet"),
        }
    }

    fn challenge(&mut self, identity: &Response<'_>) -> Result<InnerStep, Refusal> {
        let mut challenge = [0; 16];
        if let Err(e) = getrandom::fill(&mut challenge) {
            return refuse(Reason::TlsFailed, format!("no random numbers: {e}"));
        }
        let identifier = identity.identifier.wrapping_add(1);
        let data = [&[16], &challenge[..]].concat();
        let request = packet::request(identifier, TYPE_MD5_CHALLENGE, &data);
        self.md5 = Some(Md5Challenge {
            user: identity.data.to_vec(),
            identifier,
            challenge,
        });
        let code = u32::from(AttributeType::EAP_MESSAGE.0);
        Ok(InnerStep::Send(avp::encode(code, &request)))
    }
}

fn login(user: Option<&[u8]>, proof: Proof) -> Result<InnerStep, Refusal> {
    match user {
        None | Some([]) => refuse(Reason::NoUserName, "no user name in the tunnel"),
        Some(user) if user.len() > MAX_VALUE_LEN => {
            refuse(Reason::MalformedCredentials, "the user name is too long")
        }
        Some(user) => Ok(InnerStep::Check(Login {
            user: user.to_vec(),
            proof,
        })),
    }
}

/// RFC 5281 section 11.2.5: peers pad the password to hide its length.
fn unpad(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = password.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    Zeroizing::new(password.get(..length).unwrap_or_default().to_vec())
}
