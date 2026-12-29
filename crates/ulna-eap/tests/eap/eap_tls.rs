//! EAP-TLS against a rustls client.

use std::sync::Arc;

use rcgen::ExtendedKeyUsagePurpose;
use rustls::{
    ClientConfig, ClientConnection,
    crypto::aws_lc_rs,
    pki_types::{PrivateKeyDer, ServerName},
    version::{TLS12, TLS13},
};
use ulna_auth::{Login, Reason, Verdict};
use ulna_eap::*;

use crate::{
    peer::{Peer, converse, failure},
    pki::{Ca, ca, crl, leaf},
};

const CLIENT: ExtendedKeyUsagePurpose = ExtendedKeyUsagePurpose::ClientAuth;

pub fn server(ca: &Ca, crls: &[String], fragment_size: usize) -> Config {
    let cert = leaf(ca, "radius.example", ExtendedKeyUsagePurpose::ServerAuth, 1);
    let crls: Vec<_> = crls.iter().map(String::as_bytes).collect();
    let method = MethodConfig::tls(
        &ServerFiles {
            certificate: cert.certificate.pem().as_bytes(),
            private_key: cert.key.serialize_pem().as_bytes(),
            ocsp_response: None,
        },
        &ClientFiles {
            ca: ca.certificate.pem().as_bytes(),
            crls: &crls,
        },
    );
    Config {
        methods: vec![method.unwrap()],
        fragment_size,
    }
}

fn no_login(_: &Login) -> Verdict {
    panic!("EAP-TLS checks no password")
}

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
            let mut peer = Peer::new(13, &ca, Some(own), version, client_size);
            match converse(&config, &mut peer, mtu, no_login) {
                Step::Success {
                    packet,
                    msk,
                    identity,
                } => {
                    assert_eq!((packet[0], packet.len()), (3, 4));
                    assert_eq!(
                        msk.unwrap()[..],
                        peer.msk(b"client EAP encryption"),
                        "both sides must derive the same key"
                    );
                    assert_eq!(identity.as_deref(), Some("laptop.example"));
                    assert_eq!(peer.received == [0], tls13);
                }
                Step::Failure { detail, .. } => panic!("{detail:?}"),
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
            let mut peer = Peer::new(13, &ca, own, version, 1000);
            assert_eq!(
                failure(converse(&config, &mut peer, None, no_login)),
                Reason::CertificateRejected
            );
        }
    }
    // An outdated CRL cannot vouch for anyone.
    let config = server(&ca, &[crl(&ca, 7, 2021)], 1024);
    let mut peer = Peer::new(
        13,
        &ca,
        Some(leaf(&ca, "a.example", CLIENT, 2)),
        &TLS13,
        1000,
    );
    assert_eq!(
        failure(converse(&config, &mut peer, None, no_login)),
        Reason::CertificateRejected
    );
}

#[test]
fn a_peer_that_distrusts_the_server_ends_the_conversation() {
    let (ca, other) = (ca("test"), self::ca("other"));
    let config = server(&ca, &[], 1024);
    for version in [&TLS12, &TLS13] {
        let mut peer = Peer::new(
            13,
            &other,
            Some(leaf(&ca, "a.example", CLIENT, 2)),
            version,
            1000,
        );
        assert_eq!(
            failure(converse(&config, &mut peer, None, no_login)),
            Reason::TlsFailed
        );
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
    let method = MethodConfig::tls(
        &ServerFiles {
            certificate: cert.certificate.pem().as_bytes(),
            private_key: cert.key.serialize_pem().as_bytes(),
            ocsp_response: Some(b"an OCSP response"),
        },
        &ClientFiles {
            ca: ca.certificate.pem().as_bytes(),
            crls: &[],
        },
    );
    let config = Config {
        methods: vec![method.unwrap()],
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
        let mut peer = Peer::new(13, &ca, None, version, 1000);
        let name = ServerName::try_from("radius.example").unwrap();
        peer.tls = ClientConnection::new(Arc::new(client), name).unwrap();
        assert!(matches!(
            converse(&config, &mut peer, None, no_login),
            Step::Success { .. }
        ));
        assert_eq!(*recorder.0.lock().unwrap(), b"an OCSP response");
    }
}
