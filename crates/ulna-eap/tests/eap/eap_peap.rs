//! PEAP against a rustls client. `eapol_test` covers the honest peers, so
//! the point here is what they never do.

use des::{
    Des,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use md4::{Digest, Md4};
use rcgen::ExtendedKeyUsagePurpose;
use rustls::{
    ClientConnection, SupportedProtocolVersion,
    version::{TLS12, TLS13},
};
use sha1::Sha1;
use ulna_auth::{Method, Reason};
use ulna_eap::*;

use crate::{
    peer::{Peer, converse, failure, response},
    pki::{Ca, ca, leaf},
    users::check,
};

const RESULT_SUCCESS: [u8; 6] = [0x80, 3, 0, 2, 0, 1];
const RESULT_FAILURE: [u8; 6] = [0x80, 3, 0, 2, 0, 2];

pub fn server(ca: &Ca, require_crypto_binding: bool) -> Config {
    let cert = leaf(ca, "radius.example", ExtendedKeyUsagePurpose::ServerAuth, 1);
    let method = MethodConfig::peap(
        &ServerFiles {
            certificate: cert.certificate.pem().as_bytes(),
            private_key: cert.key.serialize_pem().as_bytes(),
            ocsp_response: None,
        },
        require_crypto_binding,
    );
    Config {
        methods: vec![method.unwrap()],
        fragment_size: 1024,
    }
}

/// RFC 2759 GenerateNTResponse, written apart from the server's.
fn nt_response(user: &[u8], password: &str, server: &[u8], peer: &[u8]) -> Vec<u8> {
    let challenge = Sha1::digest([peer, server, user].concat());
    let unicode: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut key = Md4::digest(unicode).to_vec();
    key.resize(21, 0);
    key.chunks(7)
        .flat_map(|part| {
            let bits: String = part.iter().map(|b| format!("{b:08b}")).collect();
            let octets: Vec<u8> = (0..8)
                .map(|i| u8::from_str_radix(&bits[7 * i..7 * i + 7], 2).unwrap() << 1)
                .collect();
            let mut block = <[u8; 8]>::try_from(&challenge[..8]).unwrap().into();
            Des::new_from_slice(&octets)
                .unwrap()
                .encrypt_block(&mut block);
            block.to_vec()
        })
        .collect()
}

/// A peer that logs in, and leaves the last word to `conclude`, which is
/// given the TLVs of the server.
fn login(
    password: &'static str,
    conclude: impl Fn(&[u8]) -> Vec<u8>,
) -> impl FnMut(&ClientConnection, &[u8]) -> Vec<u8> {
    move |_, received| match received {
        [] => vec![],
        [1] => b"\x01alice".to_vec(),
        // Challenge: OpCode, ID, MS-Length, Value-Size, then 16 octets.
        [26, 1, id, _, _, 16, rest @ ..] => {
            let peer = [7; 16];
            let nt = nt_response(b"alice", password, &rest[..16], &peer);
            let head = [26, 2, *id, 0, 59, 49];
            [&head[..], &peer, &[0; 8], &nt, &[0], b"alice"].concat()
        }
        [26, 3, _, _, _, b'S', b'=', ..] => vec![26, 3],
        [26, 4, _, _, _, message @ ..] => {
            assert!(message.starts_with(b"E=691 R=0 C="));
            vec![26, 4]
        }
        // The only packet with an EAP header.
        [1, id, _, _, 33, tlvs @ ..] => response(*id, 33, &conclude(tlvs)),
        other => panic!("unexpected {other:?}"),
    }
}

fn run(
    version: &'static SupportedProtocolVersion,
    require_crypto_binding: bool,
    tunnel: impl FnMut(&ClientConnection, &[u8]) -> Vec<u8> + 'static,
) -> (Step, Peer) {
    let ca = ca("test");
    let mut peer = Peer::new(25, &ca, None, version, 1000);
    peer.tunnel = Box::new(tunnel);
    let config = server(&ca, require_crypto_binding);
    let step = converse(&config, &mut peer, None, check);
    (step, peer)
}

#[test]
fn a_peer_without_crypto_binding_is_accepted_unless_it_is_required() {
    for version in [&TLS12, &TLS13] {
        let honest = |tlvs: &[u8]| {
            assert_eq!(tlvs[..6], RESULT_SUCCESS);
            assert_eq!(
                (tlvs[7], tlvs.len()),
                (12, 66),
                "a cryptobinding TLV follows"
            );
            RESULT_SUCCESS.to_vec()
        };
        let (step, peer) = run(version, false, login("wonderland", honest));
        let Step::Success { msk, identity, .. } = step else {
            panic!("{:?}", failure(step))
        };
        assert_eq!(msk.unwrap()[..], peer.msk(b"client EAP encryption"));
        assert_eq!(identity.as_deref(), Some("alice"));

        let (step, _) = run(version, true, login("wonderland", honest));
        assert_eq!(failure(step), Reason::BindingFailed);
    }
}

#[test]
fn refuses_a_wrong_crypto_binding() {
    // The server's own TLV sent back, as is and marked as a response.
    for subtype in [0, 1] {
        let reflect = move |tlvs: &[u8]| {
            let mut tlvs = tlvs.to_vec();
            tlvs[13] = subtype;
            tlvs
        };
        let (step, _) = run(&TLS13, false, login("wonderland", reflect));
        assert_eq!(failure(step), Reason::BindingFailed);
    }
}

#[test]
fn the_result_must_be_success_on_both_sides() {
    for (answer, expected) in [
        (RESULT_FAILURE.to_vec(), Reason::MethodRefused),
        (vec![], Reason::InvalidEapPacket),
        (
            [RESULT_SUCCESS, RESULT_FAILURE].concat(),
            Reason::InvalidEapPacket,
        ),
        (
            [&RESULT_SUCCESS[..], &[0x80, 99, 0, 0]].concat(),
            Reason::InvalidEapPacket,
        ),
        (
            [&RESULT_SUCCESS[..], &[0, 12, 0, 1, 0]].concat(),
            Reason::InvalidEapPacket,
        ),
    ] {
        let conclude = move |_: &[u8]| answer.clone();
        let (step, _) = run(&TLS13, false, login("wonderland", conclude));
        assert_eq!(failure(step), expected);
    }
    // A peer cannot talk the server out of a failure.
    let (step, _) = run(
        &TLS13,
        false,
        login("wrong", |tlvs| {
            assert_eq!(tlvs, RESULT_FAILURE);
            RESULT_SUCCESS.to_vec()
        }),
    );
    assert_eq!(failure(step), Reason::WrongPassword);
}

#[test]
fn success_cannot_be_claimed_early() {
    // Instead of the Identity, of the response, and of the last word on it.
    let claim = |after: usize| {
        let mut honest = login("wonderland", |_| RESULT_SUCCESS.to_vec());
        let mut count = 0;
        move |tls: &ClientConnection, received: &[u8]| {
            if received.is_empty() {
                return vec![];
            }
            count += 1;
            if count > after {
                return response(1, 33, &RESULT_SUCCESS);
            }
            honest(tls, received)
        }
    };
    for after in 0..3 {
        let (step, _) = run(&TLS13, false, claim(after));
        assert!(!matches!(step, Step::Success { .. }), "after {after}");
        failure(step);
    }
}

#[test]
fn an_unwanted_inner_method_or_version_is_refused() {
    let nak = |_: &ClientConnection, received: &[u8]| match received {
        [] => vec![],
        [1] => b"\x01alice".to_vec(),
        [26, ..] => vec![3, 6],
        [1, id, ..] => response(*id, 33, &RESULT_FAILURE),
        other => panic!("unexpected {other:?}"),
    };
    let (step, _) = run(&TLS13, false, nak);
    assert_eq!(failure(step), Reason::MethodRefused);

    let config = server(&ca("test"), false);
    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    assert_eq!(session.method(), Method::EapPeap);
    let step = session.respond(&response(2, 25, &[1, 22]));
    assert_eq!(failure(step), Reason::MethodRefused);
}
