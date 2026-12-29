//! MS-CHAP-V2 in RADIUS attributes, with the example of RFC 2759 section 9.2.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ulna_auth::*;
use ulna_proto::*;

const SECRET: &[u8] = b"xyzzy5461";
const CHALLENGE: [u8; 16] = *b"[]|}{?/><,`!2&&(";
const PEER_CHALLENGE: &[u8; 16] = b"!@#$%^&*()_+:3|~";
const NT_RESPONSE: [u8; 24] = [
    0x82, 0x30, 0x9e, 0xcd, 0x8d, 0x70, 0x8b, 0x5e, 0xa0, 0x8f, 0xaa, 0x39, 0x81, 0xcd, 0x83, 0x54,
    0x42, 0x33, 0x11, 0x4a, 0x3d, 0x85, 0xd6, 0xdf,
];

fn response() -> Vec<u8> {
    [&[7, 0], &PEER_CHALLENGE[..], &[0; 8], &NT_RESPONSE].concat()
}

async fn decide(user: &str, challenge: &[u8], response: &[u8]) -> Decision {
    let mut store = StaticStore::default();
    let hash = hash_password(b"clientPass").unwrap();
    for (name, credential) in [
        ("User", Credential::cleartext(b"clientPass")),
        ("Other", Credential::cleartext(b"clientPass")),
        ("Hashed", Credential::password_hash(&hash)),
    ] {
        assert!(store.insert(name.as_bytes(), credential.unwrap()));
    }
    let mut b = RequestBuilder::new(1, [9; 16]);
    b.attribute(AttributeType::USER_NAME, user.as_bytes())
        .unwrap();
    for value in [
        vendor_value(MICROSOFT, 11, challenge),
        vendor_value(MICROSOFT, 25, response),
    ] {
        b.attribute(AttributeType::VENDOR_SPECIFIC, &value).unwrap();
    }
    let datagram = b.finish(SECRET);
    let packet = Packet::parse(&datagram).unwrap();
    let request = AccessRequest {
        attributes: packet.attributes().unwrap(),
        authenticator: &packet.authenticator,
        secret: SECRET,
    };
    let decision = PasswordAuthenticator::new()
        .authenticate(&store, &request)
        .await
        .unwrap();
    assert_eq!(decision.method, Method::MsChapV2);
    decision
}

#[tokio::test]
async fn success_proves_the_server_and_allows_only_strong_keys() {
    let decision = decide("User", &CHALLENGE, &response()).await;
    let Outcome::Accept(reply) = decision.outcome else {
        panic!("refused: {:?}", decision.reason)
    };
    let proof = b"\x07S=407A5589115FD0D6209F510FE9C04566932CDA56";
    let values: Vec<_> = reply.into_iter().map(|(_, value)| value).collect();
    assert_eq!(
        values[..3],
        [
            vendor_value(MICROSOFT, 26, proof),
            vendor_value(MICROSOFT, 7, &[0, 0, 0, 1]),
            vendor_value(MICROSOFT, 8, &[0, 0, 0, 4]),
        ]
    );
    // The keys themselves are checked with radclient.
    let kinds: Vec<_> = values[3..].iter().map(|value| value[4]).collect();
    assert_eq!(kinds, [17, 16]);
}

#[tokio::test]
async fn failures_look_the_same_to_the_user() {
    let mut wrong = response();
    wrong[30] ^= 1;
    for (user, challenge, response, expected) in [
        ("User", &CHALLENGE[..], &wrong[..], Reason::WrongPassword),
        // The response is bound to the name and the challenge.
        ("Other", &CHALLENGE, &response(), Reason::WrongPassword),
        ("User", &[0; 16], &response(), Reason::WrongPassword),
        ("Nobody", &CHALLENGE, &response(), Reason::UnknownUser),
        (
            "Hashed",
            &CHALLENGE,
            &response(),
            Reason::IncompatiblePassword,
        ),
        (
            "User",
            &CHALLENGE[..8],
            &response(),
            Reason::MalformedCredentials,
        ),
        (
            "User",
            &CHALLENGE,
            &response()[..49],
            Reason::MalformedCredentials,
        ),
    ] {
        let decision = decide(user, challenge, response).await;
        assert_eq!(decision.reason, expected, "{user}");
        let Outcome::Reject(reply) = decision.outcome else {
            panic!("accepted: {user}")
        };
        let [(AttributeType::VENDOR_SPECIFIC, value)] = &reply[..] else {
            panic!("unexpected reply")
        };
        assert_eq!(value[..4], MICROSOFT.to_be_bytes());
        assert_eq!((value[4], value[6]), (2, 7), "MS-CHAP-Error, same Ident");
        let text = std::str::from_utf8(&value[7..]).unwrap();
        let challenge = text
            .strip_prefix("E=691 R=0 C=")
            .and_then(|t| t.strip_suffix(" V=3 M=Authentication failed"))
            .unwrap();
        assert_eq!(challenge.len(), 32);
        assert!(challenge.bytes().all(|c| c.is_ascii_hexdigit()));
    }
}
