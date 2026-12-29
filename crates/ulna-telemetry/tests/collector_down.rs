//! An unreachable collector must never slow the server down.

use std::time::{Duration, Instant};

use ulna_telemetry::{Config, init};

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_collector_does_not_block() {
    // Accepts connections in the kernel backlog but never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let telemetry = init(&Config {
        service_name: "ulna-test".into(),
        service_version: "0".into(),
        otlp_endpoint: Some(format!("http://{}", silent.local_addr().unwrap())),
        log_filter: "info".into(),
    })
    .unwrap();

    // Far more than the queues hold.
    let start = Instant::now();
    for i in 0..20_000 {
        tracing::info_span!("radius.request", i).in_scope(|| tracing::info!("x"));
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );

    let start = Instant::now();
    let errors = tokio::task::spawn_blocking(|| telemetry.shutdown(Duration::from_secs(1)))
        .await
        .unwrap();
    assert!(!errors.is_empty(), "lost data must be reported");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}
