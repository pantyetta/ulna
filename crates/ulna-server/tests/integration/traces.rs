//! Traces as a collector receives them.

use std::sync::{Arc, Mutex};

use opentelemetry_proto::tonic::{
    collector::trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    },
    common::v1::any_value::Value,
    trace::v1::{Span, span::SpanKind},
};
use tokio::net::TcpListener;
use tonic::{
    Request, Response, Status,
    transport::{Identity, ServerTlsConfig, server::TcpIncoming},
};

use crate::{
    eap_peap,
    eap_tls::network,
    eap_ttls,
    eapol::{eapol_test, setup},
    radclient::radclient,
    server::Server,
};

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
            .serve_with_incoming(TcpIncoming::from(listener)),
    );
    tokio::task::spawn_blocking(move || {
        let (dir, mut server, address) = setup(&endpoint);
        let networks = [
            network(dir.path(), "good", "ca"),
            eap_ttls::network(dir.path(), "hashed", "wonderland", "auth=PAP"),
            eap_peap::network(dir.path(), "windows", "wonderland"),
        ];
        for network in networks {
            assert!(eapol_test(dir.path(), address, &network, true).0);
        }
        let output = radclient(address, "User-Name = hashed\nUser-Password = wrong");
        assert!(output.contains("Received Access-Reject"), "{output}");
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    let spans = collector.0.lock().unwrap();
    let requests: Vec<_> = spans
        .iter()
        .filter(|s| s.kind == SpanKind::Server as i32)
        .collect();
    let roots: Vec<_> = requests
        .iter()
        .filter(|s| s.parent_span_id.is_empty())
        .collect();
    // What each packet was about, in order. Fragments only depend on sizes.
    let story = |root: &Span| {
        let mut packets: Vec<_> = (spans.iter())
            .filter(|s| s.parent_span_id == root.span_id && !s.name.ends_with("tls fragment"))
            .collect();
        packets.sort_by_key(|s| s.start_time_unix_nano);
        let names: Vec<_> = packets.iter().map(|s| s.name.as_str()).collect();
        names.join(", ")
    };
    let mut roots = roots;
    roots.sort_by_key(|s| s.start_time_unix_nano);
    assert!(roots.iter().all(|root| root.name == "radius.request"));
    let stories: Vec<_> = roots.iter().map(|root| story(root)).collect();
    assert_eq!(
        stories,
        [
            "eap: identity, eap-tls: method change, eap-tls: tls handshake, \
             eap-tls: tls handshake, eap-tls: tls handshake",
            "eap: identity, eap-ttls: tls handshake, eap-ttls: tls handshake, eap-ttls/pap: login",
            "eap: identity, eap-peap: method change, eap-peap: tls handshake, \
             eap-peap: tls handshake, eap-peap/mschapv2: inner identity, \
             eap-peap/mschapv2: login, eap-peap/mschapv2: inner confirmation, \
             eap-peap/mschapv2: inner confirmation",
            "pap: login",
        ]
    );
    let has = |name, root: &Span| {
        let mut spans = spans.iter().filter(|s| s.trace_id == root.trace_id);
        spans.any(|s| s.name == name && !s.parent_span_id.is_empty())
    };
    let argon2: Vec<_> = roots.iter().map(|r| has("password.verify", r)).collect();
    assert_eq!(argon2, [false, true, false, true]);
    for root in &roots[..3] {
        assert!(has("tls.handshake", root));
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
        for name in ["radius.auth.duration_ms", "network.peer.port"] {
            let mut attributes = trace.iter().flat_map(|s| &s.attributes);
            let attribute = attributes.find(|a| a.key == name).unwrap();
            let value = attribute.value.as_ref().unwrap().value.as_ref();
            assert!(matches!(value, Some(Value::IntValue(_))), "{attribute:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn telemetry_goes_over_tls_to_trusted_collectors_only() {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let identity = Identity::from_pem(certificate.pem(), key.serialize_pem());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let collector = Collector::default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identity))
            .unwrap()
            .add_service(TraceServiceServer::new(collector.clone()))
            .serve_with_incoming(TcpIncoming::from(listener)),
    );
    for trusted in [false, true] {
        let certificate = certificate.pem();
        tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().unwrap();
            let [config, ca] = ["ulna.toml", "ca.pem"].map(|name| dir.path().join(name));
            std::fs::write(&ca, certificate).unwrap();
            std::fs::write(
                &config,
                format!(
                    "[server]\nlisten = [\"127.0.0.1:0\"]\n\
                     [telemetry]\notlp_endpoint = \"https://localhost:{port}\"\n\
                     [[clients]]\nname = \"test\"\naddress = \"127.0.0.1\"\n\
                     secret = \"0123456789abcdef\"\n"
                ),
            )
            .unwrap();
            let environment = [("SSL_CERT_FILE", ca.as_path())];
            let environment = if trusted { &environment[..] } else { &[] };
            let mut server = Server::start_with(&config, environment);
            let address = server.wait_for_address();
            let output = radclient(address, "User-Name = a\nUser-Password = b");
            assert!(output.contains("Received Access-Reject"), "{output}");
            server.signal("-TERM");
            server.child.wait().unwrap();
        })
        .await
        .unwrap();
        let received = collector.0.lock().unwrap().len();
        assert_eq!(received > 0, trusted, "{received} spans");
    }
}
