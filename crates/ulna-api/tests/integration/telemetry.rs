//! What a collector receives.

use std::sync::{Arc, Mutex};

use opentelemetry_proto::tonic::{
    collector::{
        logs::v1::{
            ExportLogsServiceRequest, ExportLogsServiceResponse,
            logs_service_server::{LogsService, LogsServiceServer},
        },
        metrics::v1::{
            ExportMetricsServiceRequest, ExportMetricsServiceResponse,
            metrics_service_server::{MetricsService, MetricsServiceServer},
        },
        trace::v1::{
            ExportTraceServiceRequest, ExportTraceServiceResponse,
            trace_service_server::{TraceService, TraceServiceServer},
        },
    },
    logs::v1::LogRecord,
    trace::v1::Span,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

use crate::api::Api;

#[derive(Default)]
struct Received {
    spans: Vec<Span>,
    logs: Vec<LogRecord>,
    /// As text, to search in.
    metrics: String,
}

#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Received>>);

#[tonic::async_trait]
impl TraceService for Collector {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        let scopes = request.into_inner().resource_spans.into_iter();
        let spans = scopes.flat_map(|r| r.scope_spans).flat_map(|s| s.spans);
        self.0.lock().unwrap().spans.extend(spans);
        Ok(Response::new(Default::default()))
    }
}

#[tonic::async_trait]
impl LogsService for Collector {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let scopes = request.into_inner().resource_logs.into_iter();
        let logs = scopes
            .flat_map(|r| r.scope_logs)
            .flat_map(|s| s.log_records);
        self.0.lock().unwrap().logs.extend(logs);
        Ok(Response::new(Default::default()))
    }
}

#[tonic::async_trait]
impl MetricsService for Collector {
    async fn export(
        &self,
        request: Request<ExportMetricsServiceRequest>,
    ) -> Result<Response<ExportMetricsServiceResponse>, Status> {
        let text = format!("{:?}", request.into_inner());
        self.0.lock().unwrap().metrics.push_str(&text);
        Ok(Response::new(Default::default()))
    }
}

const TRACE: [u8; 16] = [0xab; 16];
const CALLER: [u8; 8] = [0xcd; 8];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a database"]
async fn a_change_can_be_followed_from_the_caller_to_the_database() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "otlp_endpoint = \"http://{}\"",
        listener.local_addr().unwrap()
    );
    let collector = Collector::default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(TraceServiceServer::new(collector.clone()))
            .add_service(LogsServiceServer::new(collector.clone()))
            .add_service(MetricsServiceServer::new(collector.clone()))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    tokio::task::spawn_blocking(move || {
        let mut api = Api::start_with(&endpoint);
        let hex = |octets: &[u8]| {
            octets
                .iter()
                .map(|o| format!("{o:02x}"))
                .collect::<String>()
        };
        let caller = format!("traceparent: 00-{}-{}-01", hex(&TRACE), hex(&CALLER));
        let user = json!({"password": "hunter2"}).to_string();
        let path = "/v1/users/traced-person";
        assert_eq!(api.curl("PUT", path, &user, &["-H", &caller]).0, 201);
        assert_eq!(api.delete(path), 204);
        assert_eq!(api.curl("GET", "/ready", "", &["-o", "/dev/null"]).0, 200);
        let pid = api.program.child.id().to_string();
        let killed = std::process::Command::new("kill").arg(pid).status();
        assert!(killed.unwrap().success());
        api.program.child.wait().unwrap();
    })
    .await
    .unwrap();

    let received = collector.0.lock().unwrap();
    let trace: Vec<_> = (received.spans.iter())
        .filter(|s| s.trace_id == TRACE)
        .collect();
    let named = |name: &str| {
        let span = trace.iter().find(|s| s.name == name);
        span.unwrap_or_else(|| panic!("no {name} in {:?}", received.spans))
    };
    let request = named("PUT /v1/users/{name}");
    assert_eq!(request.parent_span_id, CALLER);
    let attributes = format!("{:?}", request.attributes);
    for expected in ["ulna.api.token.name", "client.address", "IntValue(201)"] {
        assert!(attributes.contains(expected), "{attributes}");
    }
    for child in ["password.hash", "INSERT ulna_users"] {
        assert_eq!(named(child).parent_span_id, request.span_id, "{child}");
    }
    // Only the two requests began a trace, and not the health check.
    let begins = |s: &&Span| s.parent_span_id.is_empty();
    assert_eq!(received.spans.iter().filter(begins).count(), 1);

    let changes: Vec<_> = (received.logs.iter())
        .filter(|log| format!("{log:?}").contains("traced-person"))
        .collect();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].trace_id, TRACE);
    assert_eq!(changes[0].span_id, request.span_id);

    for expected in ["http.server.request.duration", "/v1/users/{name}", "https"] {
        assert!(received.metrics.contains(expected), "{}", received.metrics);
    }
    let measured = format!("{:?} {}", received.spans, received.metrics);
    assert!(!measured.contains("traced-person"), "{measured}");
    assert!(!format!("{measured} {:?}", received.logs).contains("hunter2"));
}
