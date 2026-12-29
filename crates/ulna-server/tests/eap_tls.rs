//! EAP-TLS with `eapol_test`, the wpa_supplicant test client, against the real
//! binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    fs,
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
};

use common::Server;
use opentelemetry_proto::tonic::{
    collector::trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    },
    trace::v1::Span,
};
use rcgen::*;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

const SECRET: &str = "0123456789abcdef";

struct Ca(Certificate, Issuer<'static, KeyPair>);

fn ca(dir: &Path, name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let certificate = p.self_signed(&key).unwrap();
    fs::write(dir.join(format!("{name}.pem")), certificate.pem()).unwrap();
    Ca(certificate, Issuer::new(p, key))
}

fn leaf(dir: &Path, ca: &Ca, name: &str, serial: u64) {
    let mut p = CertificateParams::new(vec![format!("{name}.example")]).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    p.serial_number = Some(serial.into());
    let key = KeyPair::generate().unwrap();
    // The CA is included so that messages need several fragments.
    let chain = p.signed_by(&key, &ca.1).unwrap().pem() + &ca.0.pem();
    fs::write(dir.join(format!("{name}.pem")), chain).unwrap();
    fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
}

/// Certificates in a directory: good, revoked and stranger (another CA).
fn setup(telemetry: &str) -> (TempDir, Server, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (own, other) = (ca(d, "ca"), ca(d, "other-ca"));
    leaf(d, &own, "server", 1);
    leaf(d, &own, "good", 2);
    leaf(d, &own, "revoked", 3);
    leaf(d, &other, "stranger", 4);
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2100, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: 3.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    fs::write(
        d.join("ca.crl"),
        crl.signed_by(&own.1).unwrap().pem().unwrap(),
    )
    .unwrap();
    fs::write(
        d.join("ulna.toml"),
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\ninclude_user_name = true\n{telemetry}\n\
             [[clients]]\nname = \"ap\"\naddress = \"127.0.0.1\"\nsecret = \"{SECRET}\"\n\
             [eap]\nfragment_size = 500\n[eap.tls]\ncertificate_file = \"server.pem\"\n\
             private_key_file = \"server.key\"\nclient_ca_file = \"ca.pem\"\ncrl_files = [\"ca.crl\"]\n"
        ),
    )
    .unwrap();
    let mut server = Server::start(&d.join("ulna.toml"));
    let address = server.wait_for_address();
    (dir, server, address)
}

fn eapol_test(
    dir: &Path,
    address: SocketAddr,
    user: &str,
    trusted: &str,
    tls13: bool,
) -> (bool, String) {
    let path = |name: String| dir.join(name).display().to_string();
    let conf = dir.join(format!("{user}-{trusted}-{tls13}.conf"));
    fs::write(
        &conf,
        format!(
            "network={{\nkey_mgmt=WPA-EAP\neap=TLS\nidentity=\"anonymous\"\nca_cert=\"{}\"\n\
             client_cert=\"{}\"\nprivate_key=\"{}\"\nfragment_size=400\n\
             phase1=\"tls_disable_tlsv1_3={}\"\n}}\n",
            path(format!("{trusted}.pem")),
            path(format!("{user}.pem")),
            path(format!("{user}.key")),
            u8::from(!tls13),
        ),
    )
    .unwrap();
    let out = Command::new("eapol_test")
        .arg("-c")
        .arg(conf)
        .args([
            "-a",
            "127.0.0.1",
            "-p",
            &address.port().to_string(),
            "-s",
            SECRET,
            "-t",
            "10",
        ])
        .output()
        .expect("eapol_test is required: run `mise bootstrap packages apply`");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn authenticates_with_tls12_and_tls13() {
    let (dir, mut server, address) = setup("");
    for (tls13, version) in [(false, "TLSv1.2"), (true, "TLSv1.3")] {
        let (ok, output) = eapol_test(dir.path(), address, "good", "ca", tls13);
        // eapol_test compares its own key with the one in the Access-Accept.
        assert!(
            ok && output.contains("MPPE keys OK: 1  mismatch: 0"),
            "{output}"
        );
        assert!(
            output.contains(&format!("Using TLS version {version}")),
            "{output}"
        );
        let line = server.wait_for("authentication client");
        assert!(
            line.contains("method=\"eap-tls\" result=\"accept\""),
            "{line}"
        );
        assert!(
            line.contains("user=\"good.example\""),
            "the verified name, not the claimed one: {line}"
        );
    }
}

#[test]
fn refuses_bad_certificates() {
    let (dir, mut server, address) = setup("");
    for tls13 in [false, true] {
        for user in ["revoked", "stranger"] {
            let (ok, output) = eapol_test(dir.path(), address, user, "ca", tls13);
            assert!(!ok && output.contains("code=3 (Access-Reject)"), "{output}");
            let line = server.wait_for("authentication client");
            assert!(
                line.contains("reason=\"certificate_rejected\"") && line.contains("detail="),
                "{line}"
            );
        }
        // A client that does not trust the server.
        let (ok, output) = eapol_test(dir.path(), address, "good", "other-ca", tls13);
        assert!(!ok, "{output}");
        server.wait_for("reason=\"tls_failed\"");
    }
}

#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Vec<Span>>>);

#[tonic::async_trait]
impl TraceService for Collector {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        let resources = request.into_inner().resource_spans;
        let spans = resources
            .into_iter()
            .flat_map(|r| r.scope_spans)
            .flat_map(|s| s.spans);
        self.0.lock().unwrap().extend(spans);
        Ok(Response::new(Default::default()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_authentication_is_one_trace() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "otlp_endpoint = \"http://{}\"",
        listener.local_addr().unwrap()
    );
    let collector = Collector::default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(TraceServiceServer::new(collector.clone()))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    tokio::task::spawn_blocking(move || {
        let (dir, mut server, address) = setup(&endpoint);
        for _ in 0..2 {
            assert!(eapol_test(dir.path(), address, "good", "ca", true).0);
        }
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    let spans = collector.0.lock().unwrap();
    let requests: Vec<_> = spans
        .iter()
        .filter(|s| s.name == "radius.request")
        .collect();
    let roots: Vec<_> = requests
        .iter()
        .filter(|s| s.parent_span_id.is_empty())
        .collect();
    assert_eq!(roots.len(), 2, "one root for each authentication");
    for root in roots {
        let trace: Vec<_> = requests
            .iter()
            .filter(|s| s.trace_id == root.trace_id)
            .collect();
        assert!(trace.len() > 4, "only {} packets", trace.len());
        let children = trace
            .iter()
            .filter(|s| s.parent_span_id == root.span_id)
            .count();
        assert_eq!(children, trace.len() - 1);
        let results = trace
            .iter()
            .flat_map(|s| &s.attributes)
            .filter(|a| a.key == "radius.auth.result");
        assert_eq!(results.count(), 1);
    }
}
