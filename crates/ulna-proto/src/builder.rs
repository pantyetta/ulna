//! Building and signing packets.

use hmac::Mac;

use crate::{
    AttributeType, Authenticator, Code, HEADER_LEN, MAX_PACKET_LEN, MAX_VALUE_LEN, Packet,
    attribute,
    crypto::{hmac_md5, md5},
};

const MESSAGE_AUTHENTICATOR_VALUE: std::ops::Range<usize> = HEADER_LEN + 2..HEADER_LEN + 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("attribute {} value is {len} octets, outside 1 to 253", kind.0)]
    ValueLength { kind: AttributeType, len: usize },
    #[error("Message-Authenticator is added automatically")]
    ReservedAttribute,
    #[error("reply would exceed 4096 octets")]
    PacketTooLong,
}

/// Builds a reply. Message-Authenticator is always present and always first,
/// which defeats the BlastRADIUS forgery (CVE-2024-3596).
#[derive(Clone)]
pub struct ResponseBuilder {
    packet: Vec<u8>,
}

impl ResponseBuilder {
    #[must_use]
    pub fn new(code: Code, request: &Packet<'_>) -> Self {
        Self::start(code, request.identifier, request.authenticator)
    }

    fn start(code: Code, identifier: u8, request_authenticator: Authenticator) -> Self {
        let mut packet = vec![code.0, identifier, 0, 0];
        packet.extend_from_slice(&request_authenticator);
        // RFC 2866 section 5.13 has no place for it there.
        if code != Code::ACCOUNTING_RESPONSE {
            attribute::push(&mut packet, AttributeType::MESSAGE_AUTHENTICATOR, &[0; 16]);
        }
        Self { packet }
    }

    pub fn attribute(&mut self, kind: AttributeType, value: &[u8]) -> Result<(), BuildError> {
        if kind == AttributeType::MESSAGE_AUTHENTICATOR {
            return Err(BuildError::ReservedAttribute);
        }
        // Empty text and string values must be omitted, not sent.
        if value.is_empty() || value.len() > MAX_VALUE_LEN {
            return Err(BuildError::ValueLength {
                kind,
                len: value.len(),
            });
        }
        if self.packet.len() + 2 + value.len() > MAX_PACKET_LEN {
            return Err(BuildError::PacketTooLong);
        }
        attribute::push(&mut self.packet, kind, value);
        Ok(())
    }

    /// Signs the reply and returns the datagram to send.
    #[must_use]
    pub fn finish(self, secret: &[u8]) -> Vec<u8> {
        let mut packet = self.sign(secret);
        // The digest covers the Request Authenticator, still in place here.
        let authenticator = md5(&[&packet, secret]);
        overwrite(&mut packet, 4..HEADER_LEN, &authenticator);
        packet
    }

    /// Fills in Length and, if there is one, Message-Authenticator.
    fn sign(self, secret: &[u8]) -> Vec<u8> {
        let mut packet = self.packet;
        let length = (packet.len() as u16).to_be_bytes();
        overwrite(&mut packet, 2..4, &length);
        if packet.first() != Some(&Code::ACCOUNTING_RESPONSE.0) {
            let mac = hmac_md5(secret, &[&packet]).finalize().into_bytes();
            overwrite(&mut packet, MESSAGE_AUTHENTICATOR_VALUE, &mac);
        }
        packet
    }
}

fn overwrite(packet: &mut [u8], range: std::ops::Range<usize>, bytes: &[u8]) {
    for (to, from) in packet
        .iter_mut()
        .skip(range.start)
        .take(range.len())
        .zip(bytes)
    {
        *to = *from;
    }
}

/// Builds an Access-Request or a Status-Server: the client side of [`ResponseBuilder`].
#[derive(Clone)]
pub struct RequestBuilder {
    reply: ResponseBuilder,
}

impl RequestBuilder {
    /// The authenticator must be unpredictable and never repeat.
    #[must_use]
    pub fn new(identifier: u8, authenticator: Authenticator) -> Self {
        Self {
            reply: ResponseBuilder::start(Code::ACCESS_REQUEST, identifier, authenticator),
        }
    }

    /// Asks whether the server is there (RFC 5997).
    #[must_use]
    pub fn status_server(identifier: u8, authenticator: Authenticator) -> Self {
        Self {
            reply: ResponseBuilder::start(Code::STATUS_SERVER, identifier, authenticator),
        }
    }

    pub fn attribute(&mut self, kind: AttributeType, value: &[u8]) -> Result<(), BuildError> {
        self.reply.attribute(kind, value)
    }

    /// Signs the request with a Message-Authenticator.
    #[must_use]
    pub fn finish(self, secret: &[u8]) -> Vec<u8> {
        self.reply.sign(secret)
    }
}
