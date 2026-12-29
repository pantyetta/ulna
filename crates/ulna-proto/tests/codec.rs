#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;
use ulna_proto::*;

const SECRET: &[u8] = b"xyzzy5461";

fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// RFC 2865 section 7.1.
fn example_request() -> Vec<u8> {
    hex("01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
         98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d
         93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8
         01 10 05 06 00 00 00 03")
}

fn request(attributes: &[u8]) -> Vec<u8> {
    let mut p = vec![1, 7, 0, 0];
    p.extend_from_slice(&[0x5a; 16]);
    p.extend_from_slice(attributes);
    let len = (p.len() as u16).to_be_bytes();
    p[2..4].copy_from_slice(&len);
    p
}

#[test]
fn rfc2865_example_request() {
    let bytes = example_request();
    let packet = Packet::parse(&bytes).unwrap();
    assert_eq!((packet.code, packet.identifier), (Code::ACCESS_REQUEST, 0));
    let a = packet.attributes().unwrap();
    assert_eq!(a.first(AttributeType::USER_NAME), Some(&b"nemo"[..]));
    assert_eq!(
        a.first(AttributeType::NAS_IP_ADDRESS),
        Some(&[192, 168, 1, 16][..])
    );
    assert_eq!(a.first(AttributeType::NAS_PORT), Some(&[0, 0, 0, 3][..]));
    let hidden = a.first(AttributeType::USER_PASSWORD).unwrap();
    let password = decrypt_user_password(hidden, SECRET, &packet.authenticator).unwrap();
    assert_eq!(&password[..], b"arctangent");
    assert_eq!(
        encrypt_user_password(b"arctangent", SECRET, &packet.authenticator).unwrap(),
        hidden
    );
    assert_eq!(
        packet.verify_message_authenticator(SECRET),
        Ok(MessageAuthenticator::Missing)
    );
}

#[test]
fn rfc2865_example_response_authenticator() {
    let request = example_request();
    let request = Packet::parse(&request).unwrap();
    let reply = hex("02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf
                     9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00
                     0e 06 c0 a8 01 03");
    let reply = Packet::parse(&reply).unwrap();
    assert_eq!(
        verify_response(&reply, &request.authenticator, SECRET),
        Ok(MessageAuthenticator::Missing)
    );
    assert_eq!(
        verify_response(&reply, &request.authenticator, b"wrong"),
        Err(IntegrityError::Mismatch)
    );
}

#[test]
fn length_field_rules() {
    let mut padded = example_request();
    padded.extend_from_slice(&[0xff; 9]);
    assert_eq!(
        Packet::parse(&padded)
            .unwrap()
            .attributes()
            .unwrap()
            .iter()
            .count(),
        4
    );

    let bytes = example_request();
    assert_eq!(
        Packet::parse(&bytes[..55]).unwrap_err(),
        PacketError::Truncated {
            declared: 56,
            received: 55
        }
    );
    assert_eq!(
        Packet::parse(&[1, 0, 0]).unwrap_err(),
        PacketError::TooShort
    );
    for length in [0_u16, 19, 4097, u16::MAX] {
        let mut p = vec![0; 70_000];
        p[2..4].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            Packet::parse(&p).unwrap_err(),
            PacketError::InvalidLength(length.into())
        );
    }
    let mut largest = vec![1, 0, 0x10, 0];
    largest.resize(4096, 0);
    assert!(Packet::parse(&largest).is_ok());
}

#[test]
fn malformed_attributes_keep_the_header_usable() {
    for (attributes, offset) in [
        (&[1, 0][..], 0),
        (&[1, 1], 0),
        (&[1, 5, b'a', b'b'], 0),
        (&[1], 0),
        (&[1, 3, b'a', 4], 3),
    ] {
        let bytes = request(attributes);
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(packet.identifier, 7);
        assert_eq!(
            packet.attributes().unwrap_err(),
            MalformedAttributes { offset }
        );
        assert!(packet.verify_message_authenticator(SECRET).is_err());
    }
}

#[test]
fn message_authenticator_must_be_single_and_sixteen_octets() {
    let one = [&[80, 18][..], &[0; 16]].concat();
    let check = |a: &[u8]| {
        Packet::parse(&request(a))
            .unwrap()
            .verify_message_authenticator(SECRET)
    };
    assert_eq!(check(&one), Err(IntegrityError::Mismatch));
    assert_eq!(
        check(&[one.clone(), one].concat()),
        Err(IntegrityError::Repeated)
    );
    assert_eq!(check(&[80, 3, 0]), Err(IntegrityError::Mismatch));
}

#[test]
fn reply_limits() {
    let bytes = example_request();
    let packet = Packet::parse(&bytes).unwrap();
    let mut b = ResponseBuilder::new(Code::ACCESS_ACCEPT, &packet);
    let kind = AttributeType::REPLY_MESSAGE;
    assert_eq!(
        b.attribute(kind, b""),
        Err(BuildError::ValueLength { kind, len: 0 })
    );
    assert_eq!(
        b.attribute(kind, &[0; 254]),
        Err(BuildError::ValueLength { kind, len: 254 })
    );
    assert_eq!(
        b.attribute(AttributeType::MESSAGE_AUTHENTICATOR, &[0; 16]),
        Err(BuildError::ReservedAttribute)
    );
    while b.attribute(kind, &[1; 253]).is_ok() {}
    assert_eq!(b.attribute(kind, &[1; 253]), Err(BuildError::PacketTooLong));
    assert!(b.finish(SECRET).len() <= MAX_PACKET_LEN);
}

#[test]
fn debug_output_hides_values() {
    let bytes = example_request();
    let packet = Packet::parse(&bytes).unwrap();
    let text = format!("{packet:?} {:?}", packet.attributes().unwrap());
    assert!(
        !text.contains("nemo") && !text.contains("110, 101, 109, 111"),
        "{text}"
    );
}

proptest! {
    #[test]
    fn arbitrary_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..5000)) {
        if let Ok(packet) = Packet::parse(&bytes) {
            let _ = packet.verify_message_authenticator(SECRET);
            if let Ok(a) = packet.attributes() {
                for (_, value) in a.iter() {
                    let _ = decrypt_user_password(value, SECRET, &packet.authenticator);
                }
            }
        }
    }

    /// Random octets rarely pass the header check, so give them a valid one.
    #[test]
    fn arbitrary_attributes_never_panic(a in proptest::collection::vec(any::<u8>(), 0..4076)) {
        let bytes = request(&a);
        let packet = Packet::parse(&bytes).unwrap();
        let _ = packet.verify_message_authenticator(SECRET);
        if let Ok(parsed) = packet.attributes() {
            let total: usize = parsed.iter().map(|(_, v)| v.len() + 2).sum();
            prop_assert_eq!(total, a.len());
        }
    }

    #[test]
    fn password_round_trip(
        password in "[^\\x00]{0,32}", secret in proptest::collection::vec(any::<u8>(), 1..80), ra: [u8; 16],
    ) {
        let hidden = encrypt_user_password(password.as_bytes(), &secret, &ra).unwrap();
        prop_assert!(hidden.len() >= 16 && hidden.len() % 16 == 0);
        let plain = decrypt_user_password(&hidden, &secret, &ra).unwrap();
        prop_assert_eq!(&plain[..], password.as_bytes());
    }

    #[test]
    fn replies_verify_and_any_changed_bit_is_detected(
        values in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..=253), 0..8),
        flip: proptest::sample::Index, bit in 0..8,
    ) {
        let request = example_request();
        let request = Packet::parse(&request).unwrap();
        let mut b = ResponseBuilder::new(Code::ACCESS_ACCEPT, &request);
        for v in &values {
            b.attribute(AttributeType::CLASS, v).unwrap();
        }
        let mut bytes = b.finish(SECRET);
        let reply = Packet::parse(&bytes).unwrap();
        prop_assert_eq!(verify_response(&reply, &request.authenticator, SECRET), Ok(MessageAuthenticator::Valid));
        let a = reply.attributes().unwrap();
        prop_assert_eq!(a.iter().next().unwrap().0, AttributeType::MESSAGE_AUTHENTICATOR);
        prop_assert!(a.all(AttributeType::CLASS).eq(values.iter().map(Vec::as_slice)));

        let i = flip.index(bytes.len());
        bytes[i] ^= 1u8 << bit;
        if let Ok(reply) = Packet::parse(&bytes) {
            prop_assert!(verify_response(&reply, &request.authenticator, SECRET).is_err());
        }
    }
}
