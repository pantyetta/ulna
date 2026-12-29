#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ulna_auth::*;
use ulna_proto::*;

const SECRET: &[u8] = b"xyzzy5461";

fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn store() -> StaticStore {
    let mut s = StaticStore::default();
    let hash = hash_password(b"arctangent").unwrap();
    let nt = nt_hash("arctangent").unwrap();
    for (name, credential) in [
        ("nemo", Credential::cleartext(b"arctangent")),
        ("flopsy", Credential::cleartext(b"arctangent")),
        ("hashed", Credential::password_hash(&hash)),
        ("windows", Credential::nt_hash(&nt)),
    ] {
        assert!(s.insert(name.as_bytes(), credential.unwrap()));
    }
    s
}

async fn check(datagram: &[u8]) -> (Method, Reason) {
    let packet = Packet::parse(datagram).unwrap();
    let request = AccessRequest {
        attributes: packet.attributes().unwrap(),
        authenticator: &packet.authenticator,
        secret: SECRET,
    };
    let d = PasswordAuthenticator::new()
        .authenticate(&store(), &request)
        .await
        .unwrap();
    let accepted = matches!(d.outcome, Outcome::Accept(_));
    assert_eq!(accepted, d.reason == Reason::Ok);
    (d.method, d.reason)
}

async fn check_attributes(attributes: &[(AttributeType, &[u8])]) -> (Method, Reason) {
    let mut b = RequestBuilder::new(1, [9; 16]);
    for (kind, value) in attributes {
        b.attribute(*kind, value).unwrap();
    }
    check(&b.finish(SECRET)).await
}

async fn pap(user: &str, password: &str) -> Reason {
    let hidden = encrypt_user_password(password.as_bytes(), SECRET, &[9; 16]).unwrap();
    let (method, reason) = check_attributes(&[
        (AttributeType::USER_NAME, user.as_bytes()),
        (AttributeType::USER_PASSWORD, &hidden),
    ])
    .await;
    assert_eq!(method, Method::Pap);
    reason
}

#[tokio::test]
async fn rfc2865_pap_example() {
    let request = hex("01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
        98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d
        93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8
        01 10 05 06 00 00 00 03");
    assert_eq!(check(&request).await, (Method::Pap, Reason::Ok));
}

#[tokio::test]
async fn rfc2865_chap_example() {
    let mut request = hex("01 01 00 47 2a ee 86 f0 8d 0d 55 96 9c a5 97 8e
        0d 33 67 a2 01 08 66 6c 6f 70 73 79 03 13 16 e9
        75 57 c3 16 18 58 95 f2 93 ff 63 44 07 72 75 04
        06 c0 a8 01 10 05 06 00 00 00 14 06 06 00 00 00
        02 07 06 00 00 00 01");
    assert_eq!(check(&request).await, (Method::Chap, Reason::Ok));
    request[40] ^= 1;
    assert_eq!(check(&request).await, (Method::Chap, Reason::WrongPassword));
}

#[tokio::test]
async fn pap_checks_cleartext_and_hashes() {
    for user in ["nemo", "hashed", "windows"] {
        assert_eq!(pap(user, "arctangent").await, Reason::Ok);
        assert_eq!(pap(user, "arctangen").await, Reason::WrongPassword);
        assert_eq!(pap(user, "").await, Reason::WrongPassword);
    }
    assert_eq!(pap("Nemo", "arctangent").await, Reason::UnknownUser);
    // The decoy is the hash of this very password: it must not let anyone in.
    assert_eq!(pap("nobody", "arctangent").await, Reason::UnknownUser);
}

#[tokio::test]
async fn chap_uses_the_challenge_attribute_and_needs_cleartext() {
    use md5::{Digest, Md5};
    let response = |challenge: &[u8]| {
        let digest = Md5::new()
            .chain_update([5])
            .chain_update("arctangent")
            .chain_update(challenge)
            .finalize();
        [&[5][..], &digest].concat()
    };
    for (user, challenge, expected) in [
        ("nemo", &b"a challenge"[..], Reason::Ok),
        ("hashed", b"a challenge", Reason::IncompatiblePassword),
        ("windows", b"a challenge", Reason::IncompatiblePassword),
        ("nobody", b"a challenge", Reason::UnknownUser),
        ("nemo", b"abcd", Reason::MalformedCredentials),
    ] {
        let result = check_attributes(&[
            (AttributeType::USER_NAME, user.as_bytes()),
            (AttributeType::CHAP_PASSWORD, &response(challenge)),
            (AttributeType::CHAP_CHALLENGE, challenge),
        ])
        .await;
        assert_eq!(result, (Method::Chap, expected), "{user}");
    }
}

#[tokio::test]
async fn rejects_requests_that_make_no_sense() {
    let name = (AttributeType::USER_NAME, &b"nemo"[..]);
    let pap = (AttributeType::USER_PASSWORD, &[0; 16][..]);
    let chap = (AttributeType::CHAP_PASSWORD, &[0; 17][..]);
    let v1 = vendor_value(MICROSOFT, 1, &[0; 50]);
    let v2 = vendor_value(MICROSOFT, 25, &[0; 50]);
    for (attributes, expected) in [
        (&[name][..], (Method::None, Reason::NoCredentials)),
        (
            &[name, pap, chap],
            (Method::None, Reason::AmbiguousCredentials),
        ),
        (
            &[name, pap, pap],
            (Method::None, Reason::AmbiguousCredentials),
        ),
        (&[pap], (Method::Pap, Reason::NoUserName)),
        (&[chap], (Method::Chap, Reason::NoUserName)),
        (
            &[name, chap, (AttributeType::VENDOR_SPECIFIC, &v2)],
            (Method::None, Reason::AmbiguousCredentials),
        ),
        (
            &[name, (AttributeType::VENDOR_SPECIFIC, &v1)],
            (Method::MsChap, Reason::UnsupportedMethod),
        ),
        (
            &[name, (AttributeType::USER_PASSWORD, b"short")],
            (Method::Pap, Reason::MalformedCredentials),
        ),
        (
            &[name, (AttributeType::CHAP_PASSWORD, b"short")],
            (Method::Chap, Reason::MalformedCredentials),
        ),
    ] {
        assert_eq!(check_attributes(attributes).await, expected);
    }
}

#[test]
fn credentials_are_validated_and_never_shown() {
    assert_eq!(
        Credential::cleartext(b"").unwrap_err(),
        CredentialError::Empty
    );
    for bad in [
        "",
        "hunter2",
        "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ",
        "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo",
    ] {
        assert_eq!(
            Credential::password_hash(bad).unwrap_err(),
            CredentialError::InvalidHash,
            "{bad}"
        );
    }
    for bad in [
        "",
        "44ebba8d5312b8d611474411f56989a",
        "44ebba8d5312b8d611474411f56989ag",
    ] {
        assert_eq!(
            Credential::nt_hash(bad).unwrap_err(),
            CredentialError::InvalidNtHash,
            "{bad}"
        );
    }
    let text = format!("{:?}", store());
    assert!(
        !text.contains("arctangent") && !text.contains("argon2id") && text.contains("NtHash([RED"),
        "{text}"
    );
}
