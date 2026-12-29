//! EAP-TLS against a rustls client.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;

use proptest::prelude::*;
use rcgen::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, SupportedProtocolVersion,
    crypto::aws_lc_rs,
    pki_types::{PrivateKeyDer, ServerName},
    version::{TLS12, TLS13},
};
use ulna_eap::*;

struct Ca {
    certificate: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

struct Leaf {
    certificate: Certificate,
    key: KeyPair,
}

fn ca(name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let certificate = p.self_signed(&key).unwrap();
    Ca {
        certificate,
        issuer: Issuer::new(p, key),
    }
}

fn leaf(ca: &Ca, name: &str, usage: ExtendedKeyUsagePurpose, serial: u64) -> Leaf {
    let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
    p.extended_key_usages = vec![usage];
    p.serial_number = Some(serial.into());
    let key = KeyPair::generate().unwrap();
    Leaf {
        certificate: p.signed_by(&key, &ca.issuer).unwrap(),
        key,
    }
}

fn crl(ca: &Ca, revoked: u64, next_update: i32) -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(next_update, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: revoked.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca.issuer)
    .unwrap()
    .pem()
    .unwrap()
}

fn server(ca: &Ca, crls: &[String], fragment_size: usize) -> Config {
    let cert = leaf(ca, "radius.example", ExtendedKeyUsagePurpose::ServerAuth, 1);
    let tls = TlsConfig::new(TlsFiles {
        certificate: cert.certificate.pem().as_bytes(),
        private_key: cert.key.serialize_pem().as_bytes(),
        client_ca: ca.certificate.pem().as_bytes(),
        crls: crls.iter().map(String::as_bytes).collect(),
        ocsp_response: None,
    })
    .unwrap();
    Config { tls, fragment_size }
}

/// The peer side of EAP-TLS.
struct Peer {
    tls: ClientConnection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    fragment: usize,
    saw_success_indication: bool,
}

impl Peer {
    fn new(
        trusted: &Ca,
        own: Option<Leaf>,
        version: &'static SupportedProtocolVersion,
        fragment: usize,
    ) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(trusted.certificate.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots);
        let config = match own {
            Some(l) => builder
                .with_client_auth_cert(
                    vec![l.certificate.der().clone()],
                    PrivateKeyDer::try_from(l.key.serialize_der()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let name = ServerName::try_from("radius.example").unwrap();
        Self {
            tls: ClientConnection::new(Arc::new(config), name).unwrap(),
            incoming: vec![],
            outgoing: vec![],
            fragment,
            saw_success_indication: false,
        }
    }

    /// Answers one EAP-Request.
    fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        assert_eq!((request[0], request[4]), (1, 13));
        assert_eq!(
            usize::from(u16::from_be_bytes([request[2], request[3]])),
            request.len()
        );
        let (flags, mut data) = (request[5], &request[6..]);
        if flags & 0x80 != 0 {
            data = &data[4..];
        }
        self.incoming.extend_from_slice(data);
        let mut reply = vec![0];
        if flags & 0x40 == 0 {
            let message = std::mem::take(&mut self.incoming);
            let mut rest = &message[..];
            let mut failed = false;
            while !rest.is_empty() && !failed {
                self.tls.read_tls(&mut rest).unwrap();
                failed = self.tls.process_new_packets().is_err();
            }
            let mut plain = [0; 8];
            if let Ok(n) = std::io::Read::read(&mut self.tls.reader(), &mut plain) {
                assert_eq!(&plain[..n], [0]);
                self.saw_success_indication = true;
            }
            while self.tls.wants_write() {
                self.tls.write_tls(&mut self.outgoing).unwrap();
            }
            let total = self.outgoing.len();
            let n = total.min(self.fragment);
            let part: Vec<u8> = self.outgoing.drain(..n).collect();
            if self.outgoing.is_empty() {
                reply.extend(part);
            } else if self.outgoing.len() + n == total {
                reply = vec![0xc0];
                reply.extend((total as u32).to_be_bytes());
                reply.extend(part);
            }
        }
        response(request[1], 13, &reply)
    }

    /// Sends the next fragment after an acknowledgement.
    fn more(&mut self, request: &[u8]) -> Vec<u8> {
        assert_eq!(request[5..], [0]);
        let n = self.outgoing.len().min(self.fragment);
        let part: Vec<u8> = self.outgoing.drain(..n).collect();
        let flags = if self.outgoing.is_empty() { 0 } else { 0x40 };
        response(request[1], 13, &[&[flags], &part[..]].concat())
    }

    fn msk(&self, tls13: bool) -> Vec<u8> {
        let (label, context): (&[u8], _) = if tls13 {
            (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13][..]))
        } else {
            (b"client EAP encryption", None)
        };
        self.tls
            .export_keying_material(vec![0; 128], label, context)
            .unwrap()[..64]
            .to_vec()
    }
}

fn response(identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let length = (5 + data.len() as u16).to_be_bytes();
    [&[2, identifier, length[0], length[1], kind], data].concat()
}

fn converse(config: &Config, peer: &mut Peer, mtu: Option<usize>) -> Step {
    let (mut session, mut step) = Session::start(config, &response(9, 1, b"anonymous"), mtu);
    let limit = config.fragment_size.min(mtu.unwrap_or(usize::MAX));
    let mut expected_id = 10;
    loop {
        let Step::Request(request) = step else {
            return step;
        };
        assert!(request.len() <= limit, "{} > {limit}", request.len());
        assert_eq!(request[1], expected_id, "each request has a new identifier");
        expected_id += 1;
        let reply = if peer.outgoing.is_empty() {
            peer.answer(&request)
        } else {
            peer.more(&request)
        };
        step = session.respond(&reply);
    }
}

fn failure(step: Step) -> FailureReason {
    match step {
        Step::Failure { packet, reason, .. } => {
            assert_eq!((packet[0], packet.len()), (4, 4));
            reason
        }
        _ => panic!("expected a failure"),
    }
}

const CLIENT: ExtendedKeyUsagePurpose = ExtendedKeyUsagePurpose::ClientAuth;

#[test]
fn succeeds_with_every_version_and_fragment_size() {
    let ca = ca("test");
    for (version, tls13) in [(&TLS12, false), (&TLS13, true)] {
        for (server_size, client_size, mtu) in [
            (1024, 1000, None),
            (200, 100, None),
            (1024, 4000, Some(300)),
            (4000, 4000, None),
        ] {
            let config = server(&ca, &[crl(&ca, 99, 2100)], server_size);
            let own = leaf(&ca, "laptop.example", CLIENT, 2);
            let mut peer = Peer::new(&ca, Some(own), version, client_size);
            match converse(&config, &mut peer, mtu) {
                Step::Success {
                    packet,
                    msk,
                    identity,
                } => {
                    assert_eq!((packet[0], packet.len()), (3, 4));
                    assert_eq!(
                        msk[..],
                        peer.msk(tls13),
                        "both sides must derive the same key"
                    );
                    assert_eq!(identity.as_deref(), Some("laptop.example"));
                    assert_eq!(peer.saw_success_indication, tls13);
                }
                Step::Failure { detail, .. } => panic!("{detail}"),
                _ => panic!("unexpected step"),
            }
        }
    }
}

#[test]
fn refuses_untrusted_revoked_missing_and_misused_certificates() {
    let (ca, other) = (ca("test"), self::ca("other"));
    let config = server(&ca, &[crl(&ca, 7, 2100)], 1024);
    for version in [&TLS12, &TLS13] {
        for own in [
            None,
            Some(leaf(&other, "a.example", CLIENT, 2)),
            Some(leaf(&ca, "a.example", CLIENT, 7)),
            Some(leaf(
                &ca,
                "a.example",
                ExtendedKeyUsagePurpose::ServerAuth,
                2,
            )),
        ] {
            let mut peer = Peer::new(&ca, own, version, 1000);
            assert_eq!(
                failure(converse(&config, &mut peer, None)),
                FailureReason::CertificateRejected
            );
        }
    }
    // An outdated CRL cannot vouch for anyone.
    let config = server(&ca, &[crl(&ca, 7, 2021)], 1024);
    let mut peer = Peer::new(&ca, Some(leaf(&ca, "a.example", CLIENT, 2)), &TLS13, 1000);
    assert_eq!(
        failure(converse(&config, &mut peer, None)),
        FailureReason::CertificateRejected
    );
}

#[test]
fn a_peer_that_distrusts_the_server_ends_the_conversation() {
    let (ca, other) = (ca("test"), self::ca("other"));
    let config = server(&ca, &[], 1024);
    for version in [&TLS12, &TLS13] {
        let mut peer = Peer::new(
            &other,
            Some(leaf(&ca, "a.example", CLIENT, 2)),
            version,
            1000,
        );
        assert_eq!(
            failure(converse(&config, &mut peer, None)),
            FailureReason::TlsFailed
        );
    }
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
    assert_eq!(failure(session.respond(&[])), FailureReason::InvalidPacket);

    let (mut session, _) = Session::start(&config, &response(1, 1, b"x"), None);
    assert_eq!(
        failure(session.respond(&response(2, 3, &[25]))),
        FailureReason::MethodRefused
    );
    let (_, step) = Session::start(&config, &response(1, 13, &[0]), None);
    assert_eq!(failure(step), FailureReason::InvalidPacket);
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
        let files = TlsFiles {
            certificate,
            private_key,
            client_ca: pem.as_bytes(),
            ..Default::default()
        };
        TlsConfig::new(files).unwrap_err().to_string()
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
        packets in proptest::collection::vec((proptest::collection::vec(any::<u8>(), 0..60), any::<bool>()), 110),
    ) {
        thread_local!(static CONFIG: Config = server(&ca("test"), &[], 1024));
        let (mut session, mut step) = CONFIG.with(|c| Session::start(c, &response(1, 1, b"x"), None));
        for (data, well_formed) in packets {
            let request = match step {
                Step::Request(r) | Step::Repeat(r) => r,
                Step::Failure { .. } => return Ok(()),
                Step::Success { .. } => panic!("random data authenticated"),
            };
            let reply = if well_formed { response(request[1], 13, &data) } else { data };
            step = session.respond(&reply);
        }
        prop_assert!(false, "the conversation never ended");
    }
}

/// Trusts anyone, and notes the stapled OCSP response.
#[derive(Debug, Default)]
struct OcspRecorder(std::sync::Mutex<Vec<u8>>);

mod recorder {
    use super::OcspRecorder;
    use rustls::{
        DigitallySignedStruct, Error, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };

    impl ServerCertVerifier for OcspRecorder {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            ocsp_response: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            *self.0.lock().unwrap() = ocsp_response.to_vec();
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

#[test]
fn staples_the_configured_ocsp_response() {
    let ca = ca("test");
    let cert = leaf(
        &ca,
        "radius.example",
        ExtendedKeyUsagePurpose::ServerAuth,
        1,
    );
    let tls = TlsConfig::new(TlsFiles {
        certificate: cert.certificate.pem().as_bytes(),
        private_key: cert.key.serialize_pem().as_bytes(),
        client_ca: ca.certificate.pem().as_bytes(),
        crls: vec![],
        ocsp_response: Some(b"an OCSP response".to_vec()),
    })
    .unwrap();
    let config = Config {
        tls,
        fragment_size: 1024,
    };
    for version in [&TLS12, &TLS13] {
        let recorder = Arc::new(OcspRecorder::default());
        let own = leaf(&ca, "a.example", CLIENT, 2);
        let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(recorder.clone())
            .with_client_auth_cert(
                vec![own.certificate.der().clone()],
                PrivateKeyDer::try_from(own.key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut peer = Peer::new(&ca, None, version, 1000);
        let name = ServerName::try_from("radius.example").unwrap();
        peer.tls = ClientConnection::new(Arc::new(client), name).unwrap();
        assert!(matches!(
            converse(&config, &mut peer, None),
            Step::Success { .. }
        ));
        assert_eq!(*recorder.0.lock().unwrap(), b"an OCSP response");
    }
}
