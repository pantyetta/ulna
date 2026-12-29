//! EAP-TTLS against a rustls client.

use md5::{Digest, Md5};
use rcgen::ExtendedKeyUsagePurpose;
use rustls::{
    ClientConnection, SupportedProtocolVersion,
    version::{TLS12, TLS13},
};
use ulna_auth::{Login, Proof, Reason};
use ulna_eap::*;

use crate::{
    peer::{Peer, converse, failure, response},
    pki::{Ca, ca, leaf},
};

const USER_NAME: u32 = 1;
const USER_PASSWORD: u32 = 2;
const CHAP_PASSWORD: u32 = 3;
const CHAP_CHALLENGE: u32 = 60;
const EAP_MESSAGE: u32 = 79;

pub fn server(ca: &Ca, fragment_size: usize) -> Config {
    let cert = leaf(ca, "radius.example", ExtendedKeyUsagePurpose::ServerAuth, 1);
    let method = MethodConfig::ttls(&ServerFiles {
        certificate: cert.certificate.pem().as_bytes(),
        private_key: cert.key.serialize_pem().as_bytes(),
        ocsp_response: None,
    });
    Config {
        methods: vec![method.unwrap()],
        fragment_size,
    }
}

/// An AVP with the M bit, as wpa_supplicant sends them.
fn avp(code: u32, data: &[u8]) -> Vec<u8> {
    let mut avp = code.to_be_bytes().to_vec();
    avp.extend((0x4000_0000 | (8 + data.len()) as u32).to_be_bytes());
    avp.extend(data);
    avp.resize(avp.len().next_multiple_of(4), 0);
    avp
}

fn md5(identifier: u8, password: &[u8], challenge: &[u8]) -> [u8; 16] {
    Md5::new()
        .chain_update([identifier])
        .chain_update(password)
        .chain_update(challenge)
        .finalize()
        .into()
}

/// Knows one user.
fn check(login: &Login) -> Reason {
    if login.user != b"alice" {
        return Reason::UnknownUser;
    }
    let right = match &login.proof {
        Proof::Password(password) => password[..] == *b"wonderland",
        Proof::Challenge {
            identifier,
            challenge,
            response,
        } => *response == md5(*identifier, b"wonderland", challenge),
    };
    if right {
        Reason::Ok
    } else {
        Reason::WrongPassword
    }
}

fn pap(password: &'static [u8]) -> impl FnMut(&ClientConnection, &[u8]) -> Vec<u8> {
    move |_, _| [avp(USER_NAME, b"alice"), avp(USER_PASSWORD, password)].concat()
}

/// `tampered` changes the challenge before use, as a replay would.
fn chap(tampered: Option<usize>) -> impl FnMut(&ClientConnection, &[u8]) -> Vec<u8> {
    move |tls, _| {
        let mut material = tls
            .export_keying_material([0; 17], b"ttls challenge", None)
            .unwrap();
        if let Some(i) = tampered {
            material[i] ^= 1;
        }
        let (challenge, id) = (&material[..16], material[16]);
        let password = [&[id], &md5(id, b"wonderland", challenge)[..]].concat();
        [
            avp(USER_NAME, b"alice"),
            avp(CHAP_CHALLENGE, challenge),
            avp(CHAP_PASSWORD, &password),
        ]
        .concat()
    }
}

fn eap_md5(_: &ClientConnection, received: &[u8]) -> Vec<u8> {
    if received.is_empty() {
        return avp(EAP_MESSAGE, &response(0, 1, b"alice"));
    }
    // AVP header without the M bit, then a Request for MD5-Challenge.
    assert_eq!(received[..5], [0, 0, 0, 79, 0]);
    let request = &received[8..];
    assert_eq!((request[0], request[4], request[5]), (1, 4, 16));
    let answer = md5(request[1], b"wonderland", &request[6..22]);
    let data = [&[16], &answer[..]].concat();
    avp(EAP_MESSAGE, &response(request[1], 4, &data))
}

fn run(
    version: &'static SupportedProtocolVersion,
    sizes: (usize, usize),
    tunnel: impl FnMut(&ClientConnection, &[u8]) -> Vec<u8> + 'static,
) -> (Step, Peer) {
    let ca = ca("test");
    let mut peer = Peer::new(21, &ca, None, version, sizes.1);
    peer.tunnel = Box::new(tunnel);
    let step = converse(&server(&ca, sizes.0), &mut peer, None, check);
    (step, peer)
}

#[test]
fn succeeds_with_every_inner_method_version_and_fragment_size() {
    for version in [&TLS12, &TLS13] {
        for sizes in [(1024, 1000), (200, 50), (4000, 4000)] {
            let runs = [
                run(version, sizes, pap(b"wonderland")),
                run(version, sizes, pap(b"wonderland\0\0\0\0\0\0")),
                run(version, sizes, chap(None)),
                run(version, sizes, eap_md5),
            ];
            for (step, peer) in runs {
                let Step::Success { msk, identity, .. } = step else {
                    panic!("{:?}", failure(step))
                };
                assert_eq!(msk[..], peer.msk(b"ttls keying material"));
                assert_eq!(identity.as_deref(), Some("alice"));
            }
        }
    }
}

#[test]
fn reports_who_failed_inside_the_tunnel() {
    let (step, _) = run(&TLS13, (1024, 1000), pap(b"wrong"));
    let Step::Failure {
        reason, identity, ..
    } = step
    else {
        panic!()
    };
    assert_eq!(reason, Reason::WrongPassword);
    assert_eq!(identity.as_deref(), Some("alice"));
}

#[test]
fn refuses_a_chap_challenge_from_elsewhere() {
    // An octet of the challenge, then the identifier.
    for version in [&TLS12, &TLS13] {
        for tampered in [0, 16] {
            let (step, _) = run(version, (1024, 1000), chap(Some(tampered)));
            assert_eq!(failure(step), Reason::MalformedCredentials);
        }
    }
}

#[test]
fn refuses_nonsense_inside_the_tunnel() {
    let name = avp(USER_NAME, b"alice");
    let password = avp(USER_PASSWORD, b"wonderland");
    let unknown = avp(9999, b"?");
    let mut optional = unknown.clone();
    optional[4] = 0;
    let mut vendor = avp(USER_PASSWORD, b"\0\0\x01\x37wonderland");
    vendor[4] = 0xc0;
    let inner_tls = avp(EAP_MESSAGE, &response(0, 13, &[0]));
    for (avps, expected) in [
        (vec![], Reason::NoCredentials),
        (vec![&name], Reason::NoCredentials),
        (vec![&password], Reason::NoUserName),
        (vec![&name, &name, &password], Reason::MalformedCredentials),
        (vec![&name, &password, &unknown], Reason::UnsupportedMethod),
        (vec![&name, &vendor], Reason::UnsupportedMethod),
        (vec![&name, &password, &optional], Reason::Ok),
        (vec![&password, &inner_tls], Reason::AmbiguousCredentials),
        (vec![&inner_tls], Reason::InvalidEapPacket),
        (vec![&vec![1, 2, 3]], Reason::MalformedCredentials),
    ] {
        let avps: Vec<u8> = avps.into_iter().flatten().copied().collect();
        for version in [&TLS12, &TLS13] {
            let avps = avps.clone();
            let (step, _) = run(version, (1024, 1000), move |_, _| avps.clone());
            let result = match step {
                Step::Success { .. } => Reason::Ok,
                other => failure(other),
            };
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn an_inner_nak_or_a_change_of_method_ends_the_conversation() {
    let after_identity = |answer: fn(u8) -> Vec<u8>| {
        move |_: &ClientConnection, received: &[u8]| match received.get(9) {
            None => avp(EAP_MESSAGE, &response(0, 1, b"alice")),
            Some(identifier) => answer(*identifier),
        }
    };
    let nak = after_identity(|id| avp(EAP_MESSAGE, &response(id, 3, &[26])));
    let (step, _) = run(&TLS13, (1024, 1000), nak);
    assert_eq!(failure(step), Reason::MethodRefused);

    let switch =
        after_identity(|_| [avp(USER_NAME, b"alice"), avp(USER_PASSWORD, b"wonderland")].concat());
    let (step, _) = run(&TLS13, (1024, 1000), switch);
    assert_eq!(failure(step), Reason::MalformedCredentials);
}

#[test]
fn refuses_an_unknown_version() {
    let config = server(&ca("test"), 1024);
    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    let step = session.respond(&response(2, 21, &[1, 22]));
    assert_eq!(failure(step), Reason::MethodRefused);
}
