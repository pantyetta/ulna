//! Parsing packets and checking their integrity.

use hmac::Mac;

use crate::{
    AttributeType, Attributes, HEADER_LEN, MAX_PACKET_LEN, MalformedAttributes,
    crypto::{hmac_md5, md5},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(pub u8);

impl Code {
    pub const ACCESS_REQUEST: Self = Self(1);
    pub const ACCESS_ACCEPT: Self = Self(2);
    pub const ACCESS_REJECT: Self = Self(3);
    pub const ACCOUNTING_REQUEST: Self = Self(4);
    pub const ACCOUNTING_RESPONSE: Self = Self(5);
    pub const ACCESS_CHALLENGE: Self = Self(11);
    pub const STATUS_SERVER: Self = Self(12);
    /// RFC 5176
    pub const DISCONNECT_REQUEST: Self = Self(40);
    pub const COA_REQUEST: Self = Self(43);
    /// RFC 7930
    pub const PROTOCOL_ERROR: Self = Self(52);
}

pub type Authenticator = [u8; 16];

/// The packet must be silently discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("shorter than a RADIUS header")]
    TooShort,
    #[error("Length field is {0}, outside 20 to 4096")]
    InvalidLength(usize),
    #[error("Length field is {declared} but only {received} octets arrived")]
    Truncated { declared: usize, received: usize },
}

/// A packet with a valid header. Attributes are checked separately, because a
/// malformed attribute may still have to be answered.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub code: Code,
    pub identifier: u8,
    pub authenticator: Authenticator,
    pub(crate) attributes: AttributeBytes<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct AttributeBytes<'a>(pub(crate) &'a [u8]);

impl std::fmt::Debug for AttributeBytes<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} octets", self.0.len())
    }
}

impl<'a> Packet<'a> {
    pub fn parse(datagram: &'a [u8]) -> Result<Self, PacketError> {
        let (&[code, identifier, high, low], _) = datagram
            .split_first_chunk::<4>()
            .ok_or(PacketError::TooShort)?;
        let declared = usize::from(u16::from_be_bytes([high, low]));
        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&declared) {
            return Err(PacketError::InvalidLength(declared));
        }
        // Octets beyond Length are padding and are ignored.
        let packet = datagram.get(..declared).ok_or(PacketError::Truncated {
            declared,
            received: datagram.len(),
        })?;
        let (authenticator, attributes) = packet
            .get(4..)
            .and_then(|rest| rest.split_first_chunk::<16>())
            .ok_or(PacketError::TooShort)?;
        Ok(Self {
            code: Code(code),
            identifier,
            authenticator: *authenticator,
            attributes: AttributeBytes(attributes),
        })
    }

    pub fn attributes(&self) -> Result<Attributes<'a>, MalformedAttributes> {
        Attributes::parse(self.attributes.0)
    }

    /// Checks the Message-Authenticator of a request (RFC 3579 section 3.2).
    ///
    /// Whether a missing one is acceptable is up to the caller.
    pub fn verify_message_authenticator(
        &self,
        secret: &[u8],
    ) -> Result<MessageAuthenticator, IntegrityError> {
        self.verify_with(secret, &self.authenticator)
    }

    fn verify_with(
        &self,
        secret: &[u8],
        request_authenticator: &Authenticator,
    ) -> Result<MessageAuthenticator, IntegrityError> {
        let attributes = self.attributes()?;
        let mut found = attributes.all(AttributeType::MESSAGE_AUTHENTICATOR);
        let Some(received) = found.next() else {
            return Ok(MessageAuthenticator::Missing);
        };
        if found.next().is_some() {
            return Err(IntegrityError::Repeated);
        }
        if received.len() != 16 {
            return Err(IntegrityError::Mismatch);
        }

        // Computed with the attribute's own value set to zero.
        let mut mac = hmac_md5(secret, &[&self.header(), request_authenticator]);
        for (kind, value) in attributes.iter() {
            mac.update(&[kind.0, (value.len() + 2) as u8]);
            if kind == AttributeType::MESSAGE_AUTHENTICATOR {
                mac.update(&[0; 16]);
            } else {
                mac.update(value);
            }
        }
        // Constant time.
        mac.verify_slice(received)
            .map(|()| MessageAuthenticator::Valid)
            .map_err(|_| IntegrityError::Mismatch)
    }

    pub(crate) fn header(&self) -> [u8; 4] {
        let [high, low] = ((HEADER_LEN + self.attributes.0.len()) as u16).to_be_bytes();
        [self.code.0, self.identifier, high, low]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum MessageAuthenticator {
    Valid,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityError {
    #[error(transparent)]
    Malformed(#[from] MalformedAttributes),
    #[error("more than one Message-Authenticator")]
    Repeated,
    #[error("Message-Authenticator does not match")]
    Mismatch,
}

/// The client side: checks a reply against the request it answers.
pub fn verify_response(
    response: &Packet<'_>,
    request_authenticator: &Authenticator,
    secret: &[u8],
) -> Result<MessageAuthenticator, IntegrityError> {
    let attributes = response.attributes()?;
    let expected = md5(&[
        &response.header(),
        request_authenticator,
        attributes.as_bytes(),
        secret,
    ]);
    if expected != response.authenticator {
        return Err(IntegrityError::Mismatch);
    }
    response.verify_with(secret, request_authenticator)
}
