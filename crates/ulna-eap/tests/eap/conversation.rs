//! What does not depend on the method: identities, negotiation and nonsense.

use proptest::prelude::*;
use rcgen::KeyPair;
use ulna_auth::{Method, Reason};
use ulna_eap::*;

use crate::{
    eap_peap,
    eap_tls::server,
    eap_ttls,
    peer::{failure, response},
    pki::ca,
};

fn offering(methods: &[&str]) -> Config {
    let ca = ca("test");
    let methods = methods.iter().map(|name| match *name {
        "tls" => server(&ca, &[], 1024).methods.remove(0),
        "peap" => eap_peap::server(&ca, false).methods.remove(0),
        _ => eap_ttls::server(&ca, 1024).methods.remove(0),
    });
    Config {
        methods: methods.collect(),
        fragment_size: 1024,
    }
}

#[test]
fn a_nak_selects_another_method_only_before_one_has_begun() {
    let config = offering(&["ttls", "tls"]);
    let (mut session, step) = Session::start(&config, &response(1, 1, b"x"), None);
    assert!(matches!(step, Step::Request(r) if r == [1, 2, 0, 6, 21, 0x20]));
    assert_eq!(session.method(), Method::EapTtls);
    let step = session.respond(&response(2, 3, &[25, 13]));
    assert!(matches!(step, Step::Request(r) if r == [1, 3, 0, 6, 13, 0x20]));
    assert_eq!(session.method(), Method::EapTls);
    // Each method is offered once.
    let step = session.respond(&response(3, 3, &[21]));
    assert_eq!(failure(step), Reason::MethodRefused);

    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    // The first of two fragments: the method has begun.
    let part = [0xc0, 0, 0, 0, 9, 22];
    assert!(matches!(
        session.respond(&response(2, 21, &part)),
        Step::Request(_)
    ));
    assert!(matches!(
        session.respond(&response(3, 3, &[13])),
        Step::Repeat(_)
    ));
}

#[test]
fn identity_start_nak_and_invalid_packets() {
    let config = server(&ca("test"), &[], 1024);
    let (mut session, step) = Session::start(&config, &[], None);
    let Step::Request(request) = step else {
        panic!()
    };
    assert_eq!(request, [1, 1, 0, 5, 1]);

    // A wrong identifier repeats the request, five times at most.
    for _ in 0..4 {
        assert!(matches!(session.respond(&response(77, 1, b"x")), Step::Repeat(r) if r == request));
    }
    let Step::Request(start) = session.respond(&response(1, 1, b"x")) else {
        panic!()
    };
    assert_eq!(start, [1, 2, 0, 6, 13, 0x20]);
    assert!(matches!(session.respond(&[2, 2]), Step::Repeat(r) if r == start));
    assert_eq!(failure(session.respond(&[])), Reason::InvalidEapPacket);

    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    assert_eq!(
        failure(session.respond(&response(2, 3, &[25]))),
        Reason::MethodRefused
    );
    let (_, step) = Session::start(&config, &response(1, 13, &[0]), None);
    assert_eq!(failure(step), Reason::InvalidEapPacket);
}

#[test]
fn refuses_oversized_messages() {
    let config = server(&ca("test"), &[], 1024);
    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    let huge = [&[0xc0, 0, 1, 0, 1][..], &[0; 100]].concat();
    assert!(matches!(
        session.respond(&response(2, 13, &huge)),
        Step::Repeat(_)
    ));
    // More than announced.
    let long = [&[0x80, 0, 0, 0, 5][..], &[0; 100]].concat();
    assert!(matches!(
        session.respond(&response(2, 13, &long)),
        Step::Repeat(_)
    ));
}

#[test]
fn configuration_errors_do_not_quote_files() {
    let secret = b"-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----\n";
    let ca = ca("test");
    let pem = ca.certificate.pem();
    let error = |certificate: &[u8], private_key: &[u8]| {
        let files = ServerFiles {
            certificate,
            private_key,
            ocsp_response: None,
        };
        MethodConfig::ttls(&files).unwrap_err().to_string()
    };
    assert!(!error(pem.as_bytes(), secret).contains("hunter2"));
    assert!(error(b"", secret).contains("certificate_file"));
    let unrelated = KeyPair::generate().unwrap().serialize_pem();
    assert!(error(pem.as_bytes(), unrelated.as_bytes()).contains("not usable"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn random_responses_never_panic_and_always_end(
        kind in prop_oneof![Just(13_u8), Just(21), Just(25)],
        packets in proptest::collection::vec((proptest::collection::vec(any::<u8>(), 0..60), any::<bool>()), 110),
    ) {
        thread_local!(static CONFIG: Vec<(u8, Config)> = vec![
            (13, offering(&["tls"])), (21, offering(&["ttls"])), (25, offering(&["peap"])),
        ]);
        let (mut session, mut step) = CONFIG.with(|c| Session::start(&c.iter().find(|(k, _)| *k == kind).unwrap().1, &response(1, 1, b"x"), None));
        for (data, well_formed) in packets {
            let request = match step {
                Step::Request(r) | Step::Repeat(r) => r,
                Step::Failure { .. } => return Ok(()),
                Step::Success { .. } | Step::Authenticate(_) => panic!("random data authenticated"),
            };
            let reply = if well_formed { response(request[1], kind, &data) } else { data };
            step = session.respond(&reply);
        }
        prop_assert!(false, "the conversation never ended");
    }
}
