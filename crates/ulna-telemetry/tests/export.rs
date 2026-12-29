//! All three signals reach an OTLP collector, over real gRPC.

use std::time::Duration;

use opentelemetry_proto::tonic::collector::{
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
};
use tokio::{net::TcpListener, sync::mpsc};
use tonic::{Request, Response, Status, async_trait, transport::server::TcpIncoming};
use ulna_telemetry::{Config, init, names};

#[derive(Clone)]
struct Collector(mpsc::UnboundedSender<(&'static str, String)>);

#[async_trait]
impl TraceService for Collector {
    async fn export(
        &self,
        r: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        let _ = self.0.send(("trace", format!("{:?}", r.into_inner())));
        Ok(Response::new(Default::default()))
    }
}
#[async_trait]
impl MetricsService for Collector {
    async fn export(
        &self,
        r: Request<ExportMetricsServiceRequest>,
    ) -> Result<Response<ExportMetricsServiceResponse>, Status> {
        let _ = self.0.send(("metric", format!("{:?}", r.into_inner())));
        Ok(Response::new(Default::default()))
    }
}
#[async_trait]
impl LogsService for Collector {
    async fn export(
        &self,
        r: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let _ = self.0.send(("log", format!("{:?}", r.into_inner())));
        Ok(Response::new(Default::default()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn exports_traces_metrics_and_logs() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let c = Collector(tx);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(TraceServiceServer::new(c.clone()))
            .add_service(MetricsServiceServer::new(c.clone()))
            .add_service(LogsServiceServer::new(c))
            .serve_with_incoming(TcpIncoming::from(listener)),
    );

    let telemetry = init(&Config {
        service_name: "ulna-test".into(),
        service_version: "1.2.3".into(),
        otlp_endpoint: Some(format!("http://{addr}")),
        log_filter: "info".into(),
    })
    .unwrap();
    tracing::info_span!("radius.request").in_scope(|| tracing::info!("hello from the test"));
    telemetry.set_log_filter("error").unwrap();
    tracing::info_span!("quiet.span").in_scope(|| tracing::info!("filtered out"));
    opentelemetry::global::meter("ulna")
        .u64_counter(names::metric::SERVER_REQUESTS)
        .build()
        .add(1, &[]);
    let errors = tokio::task::spawn_blocking(|| telemetry.shutdown(Duration::from_secs(5)))
        .await
        .unwrap();
    assert!(errors.is_empty(), "{errors:?}");

    let mut got = Vec::new();
    while let Ok(item) = rx.try_recv() {
        got.push(item);
    }
    let logs = got.iter().filter(|(s, _)| *s == "log");
    assert!(logs.clone().count() > 0 && logs.clone().all(|(_, b)| !b.contains("filtered out")));
    for (signal, text) in [
        ("trace", "quiet.span"),
        ("trace", names::span::REQUEST),
        ("metric", names::metric::SERVER_REQUESTS),
        ("log", "hello from the test"),
    ] {
        let body = &got
            .iter()
            .find(|(s, _)| *s == signal)
            .unwrap_or_else(|| panic!("no {signal} received"))
            .1;
        assert!(body.contains(text), "{signal}: {body}");
        assert!(
            body.contains("ulna-test")
                && body.contains("1.2.3")
                && body.contains("service.instance.id"),
            "{signal}: {body}"
        );
    }
}
