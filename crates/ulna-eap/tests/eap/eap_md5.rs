//! MD5-Challenge without a tunnel.

use md5::{Digest, Md5};
use ulna_auth::{Method, Reason};
use ulna_eap::*;

use crate::{
    peer::{failure, response},
    users::check,
};

fn run(user: &[u8], password: &str) -> Step {
    let config = Config {
        methods: vec![MethodConfig::md5()],
        fragment_size: 1024,
    };
    let (mut session, step) = Session::start(&config, &response(1, 1, user), None);
    assert_eq!(session.method(), Method::EapMd5);
    let Step::Request(request) = step else {
        panic!("expected a challenge")
    };
    assert_eq!(
        (&request[..6], request.len()),
        (&[1, 2, 0, 22, 4, 16][..], 22)
    );
    let digest = Md5::new()
        .chain_update([2])
        .chain_update(password)
        .chain_update(&request[6..])
        .finalize();
    // An optional name follows the value.
    let answer = [&[16], &digest[..], b"name"].concat();
    let Step::Authenticate(login) = session.respond(&response(2, 4, &answer)) else {
        panic!("expected a login")
    };
    session.authenticated(check(&login))
}

#[test]
fn succeeds_without_keys() {
    let Step::Success {
        packet,
        msk,
        identity,
    } = run(b"alice", "wonderland")
    else {
        panic!("refused")
    };
    assert_eq!(packet, [3, 2, 0, 4]);
    assert!(msk.is_none());
    assert_eq!(identity.as_deref(), Some("alice"));
}

#[test]
fn refuses_wrong_passwords_and_unknown_users() {
    assert_eq!(failure(run(b"alice", "wrong")), Reason::WrongPassword);
    assert_eq!(failure(run(b"bob", "wonderland")), Reason::UnknownUser);
}
