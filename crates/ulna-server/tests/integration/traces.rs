//! Traces as a collector receives them.

use std::sync::{Arc, Mutex};

use opentelemetry_proto::tonic::{
    collector::trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    },
    common::v1::any_value::Value,
    trace::v1::Span,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

use crate::{
    eap_tls::network,
    eapol::{eapol_test, setup},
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
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    tokio::task::spawn_blocking(move || {
        let (dir, mut server, address) = setup(&endpoint);
        for _ in 0..2 {
            assert!(
                eapol_test(
                    dir.path(),
                    address,
                    &network(dir.path(), "good", "ca"),
                    true
                )
                .0
            );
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
        for name in ["radius.auth.duration_ms", "network.peer.port"] {
            let mut attributes = trace.iter().flat_map(|s| &s.attributes);
            let attribute = attributes.find(|a| a.key == name).unwrap();
            let value = attribute.value.as_ref().unwrap().value.as_ref();
            assert!(matches!(value, Some(Value::IntValue(_))), "{attribute:?}");
        }
    }
}
