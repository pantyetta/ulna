//! What is different about accounting packets (RFC 2866).

use hmac::Mac;

use crate::{
    Packet,
    crypto::{hmac_md5, md5},
};

impl Packet<'_> {
    /// Checks the Request Authenticator of an Accounting-Request (RFC 2866
    /// section 3): a digest over the packet and the secret.
    #[must_use]
    pub fn verify_accounting_request(&self, secret: &[u8]) -> bool {
        let expected = md5(&[&self.header(), &[0; 16], self.attributes.0, secret]);
        // Comparing the MACs of both takes the same time wherever they differ.
        hmac_md5(secret, &[&expected])
            .verify_slice(
                &hmac_md5(secret, &[&self.authenticator])
                    .finalize()
                    .into_bytes(),
            )
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Code, MessageAuthenticator, ResponseBuilder, verify_response};

    #[test]
    fn only_the_right_secret_and_content_verify() {
        // Acct-Status-Type = Start, Acct-Session-Id = "1"; secret "s3cret".
        let mut datagram = vec![4, 7, 0, 29];
        let attributes = [40, 6, 0, 0, 0, 1, 44, 3, b'1'];
        let digest = md5(&[&datagram, &[0; 16], &attributes, b"s3cret"]);
        datagram.extend(digest);
        datagram.extend(attributes);
        let verify = |datagram: &[u8], secret: &[u8]| {
            let packet = Packet::parse(datagram).unwrap();
            packet.verify_accounting_request(secret)
        };
        assert!(verify(&datagram, b"s3cret"));
        assert!(!verify(&datagram, b"other"));
        for position in [1, 4, 25] {
            let mut changed = datagram.clone();
            changed[position] ^= 1;
            assert!(!verify(&changed, b"s3cret"), "{position}");
        }
    }

    #[test]
    fn a_reply_needs_no_attributes() {
        let request = [&[4, 7, 0, 20][..], &[9; 16]].concat();
        let request = Packet::parse(&request).unwrap();
        let reply = ResponseBuilder::new(Code::ACCOUNTING_RESPONSE, &request).finish(b"s3cret");
        assert_eq!(reply.len(), crate::HEADER_LEN);
        let reply = Packet::parse(&reply).unwrap();
        let verified = verify_response(&reply, &request.authenticator, b"s3cret");
        assert_eq!(verified, Ok(MessageAuthenticator::Missing));
    }
}
