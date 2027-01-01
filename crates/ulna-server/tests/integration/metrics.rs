//! Metrics as a collector receives them.

use std::{
    collections::BTreeSet,
    fs,
    net::UdpSocket,
    sync::{Arc, Mutex},
    time::Duration,
};

use opentelemetry_proto::tonic::{
    collector::metrics::v1::{
        ExportMetricsServiceRequest, ExportMetricsServiceResponse,
        metrics_service_server::{MetricsService, MetricsServiceServer},
    },
    common::v1::{KeyValue, any_value::Value},
    metrics::v1::metric::Data,
};
use tokio::net::TcpListener;
use tonic::{Request, Response, Status, transport::server::TcpIncoming};

use crate::{
    database::{add_user, port, sql, table},
    eap_ttls,
    eapol::{eapol_test, setup},
    radclient::radclient,
    server::Server,
};

/// Each as `name key=value ...`, with the keys in order.
#[derive(Clone, Default)]
struct Collector(Arc<Mutex<BTreeSet<String>>>);

#[tonic::async_trait]
impl MetricsService for Collector {
    async fn export(
        &self,
        request: Request<ExportMetricsServiceRequest>,
    ) -> Result<Response<ExportMetricsServiceResponse>, Status> {
        let resources = request.into_inner().resource_metrics;
        let metrics = resources
            .into_iter()
            .flat_map(|r| r.scope_metrics)
            .flat_map(|s| s.metrics);
        let mut all = self.0.lock().unwrap();
        for metric in metrics {
            let series: Vec<_> = match metric.data.unwrap() {
                Data::Gauge(g) => g.data_points.into_iter().map(|p| p.attributes).collect(),
                Data::Sum(s) => s.data_points.into_iter().map(|p| p.attributes).collect(),
                Data::Histogram(h) => h.data_points.into_iter().map(|p| p.attributes).collect(),
                other => panic!("{other:?}"),
            };
            all.extend(series.into_iter().map(|s| describe(&metric.name, s)));
        }
        Ok(Response::new(Default::default()))
    }
}

fn describe(name: &str, attributes: Vec<KeyValue>) -> String {
    let mut words: Vec<_> = attributes
        .into_iter()
        .map(|a| match a.value.unwrap().value.unwrap() {
            Value::StringValue(value) => format!(" {}={value}", a.key),
            other => panic!("{other:?}"),
        })
        .collect();
    words.sort();
    format!("{name}{}", words.concat())
}

/// Returns the setting that sends metrics to the collector.
async fn collect() -> (Collector, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "otlp_endpoint = \"http://{}\"\n",
        listener.local_addr().unwrap()
    );
    let collector = Collector::default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(MetricsServiceServer::new(collector.clone()))
            .serve_with_incoming(TcpIncoming::from(listener)),
    );
    (collector, endpoint)
}

impl Collector {
    fn has(&self, expected: &[&str]) {
        let all = self.0.lock().unwrap();
        for expected in expected {
            assert!(all.contains(*expected), "{expected} is not in {all:#?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn authentications_and_the_process_are_measured() {
    let (collector, endpoint) = collect().await;
    tokio::task::spawn_blocking(move || {
        let (dir, mut server, address) = setup(&endpoint);
        let network = eap_ttls::network(dir.path(), "alice", "wonderland", "auth=PAP");
        assert!(eapol_test(dir.path(), address, &network, true).0);
        let output = radclient(address, "User-Name = alice\nUser-Password = wrong");
        assert!(output.contains("Received Access-Reject"), "{output}");
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    collector.has(&[
        "radius.auth.results client=ap result=accept",
        "radius.auth.results client=ap result=reject",
        "radius.auth.reasons method=eap-ttls/pap reason=ok result=accept",
        "radius.auth.reasons method=pap reason=wrong_password result=reject",
        "radius.auth.duration method=pap result=reject",
        "radius.step.duration step=tls.handshake",
        "radius.certificate.expiry file=certificate use=eap",
        "radius.certificate.expiry file=crl use=eap",
        "process.cpu.time cpu.mode=user",
        "process.memory.usage",
        "process.uptime",
        "system.cpu.logical.count",
    ]);
}

/// The SDK would put those beyond the 2000th in one series without a name.
#[tokio::test(flavor = "multi_thread")]
async fn every_one_of_many_clients_is_counted() {
    const CLIENTS: usize = 2500;
    let (collector, endpoint) = collect().await;
    tokio::task::spawn_blocking(move || {
        let addresses: Vec<_> = (0..CLIENTS)
            .map(|i| format!("127.1.{}.{}", i / 250, i % 250 + 1))
            .collect();
        let clients: String = (addresses.iter())
            .map(|a| {
                format!("[[clients]]\nname = \"{a}\"\naddress = \"{a}\"\nsecret = \"0123456789abcdef\"\n")
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ulna.toml");
        let config =
            format!("[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\n{endpoint}{clients}");
        fs::write(&path, config).unwrap();
        let mut server = Server::start(&path);
        let address = server.wait_for_address();
        // Nobody answers a packet without a Message-Authenticator.
        let packet = [&[1, 1, 0, 20][..], &[7; 16]].concat();
        for (i, a) in addresses.iter().enumerate() {
            let socket = UdpSocket::bind((a.as_str(), 0)).unwrap();
            socket.send_to(&packet, address).unwrap();
            if i % 50 == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    let all = collector.0.lock().unwrap();
    for name in ["radius.server.requests", "radius.server.discards"] {
        let prefix = format!("{name} client=127.1.");
        let series = all.iter().filter(|s| s.starts_with(&prefix)).count();
        assert_eq!(series, CLIENTS, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_left_the_configuration_is_no_longer_measured() {
    let (collector, endpoint) = collect().await;
    let before = collector.clone();
    tokio::task::spawn_blocking(move || {
        let (dir, mut server, _) = setup(&endpoint);
        let path = dir.path().join("ulna.toml");
        let config = fs::read_to_string(&path).unwrap();
        fs::write(&path, config.replace("crl_files = [\"ca.crl\"]", "")).unwrap();
        server.signal("-HUP");
        server.wait_for("configuration reloaded");
        before.0.lock().unwrap().clear();
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    collector.has(&["radius.certificate.expiry file=certificate use=eap"]);
    let all = collector.0.lock().unwrap();
    assert!(!all.iter().any(|s| s.contains("file=crl")), "{all:#?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a database"]
async fn the_database_is_measured() {
    let (collector, endpoint) = collect().await;
    tokio::task::spawn_blocking(move || {
        add_user("measured", "pw");
        sql(
            "radius",
            "INSERT INTO ulna_sessions (client, nas, session_id, started_at, updated_at) \
             VALUES ('measured', 'measured', '1', now(), now())",
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ulna.toml");
        let config = format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\n{endpoint}{}\
             [accounting]\nlisten = [\"127.0.0.2:0\"]\nkeep_days = 30\n\
             [[clients]]\nname = \"ap\"\naddress = \"127.0.0.1\"\n\
             secret = \"0123456789abcdef\"\n",
            table("radius", port())
        );
        fs::write(&path, config).unwrap();
        let mut server = Server::start(&path);
        let address = server.wait_for_address();
        server.wait_for("accounting ready");
        let output = radclient(address, "User-Name = measured\nUser-Password = pw");
        assert!(output.contains("Received Access-Accept"), "{output}");
        // The first count is as old as the server, but nothing says when it ends.
        std::thread::sleep(Duration::from_secs(1));
        server.signal("-TERM");
        server.child.wait().unwrap();
    })
    .await
    .unwrap();

    collector.has(&[
        "db.client.operation.duration db.collection.name=ulna_users \
         db.operation.name=SELECT db.system.name=postgresql",
        "db.client.connection.count db.client.connection.pool.name=authentication \
         db.client.connection.state=idle",
        "db.client.connection.max db.client.connection.pool.name=accounting",
        "radius.accounting.sessions client=measured",
        "radius.accounting.ready",
        "radius.clients.count",
        "radius.clients.checked",
    ]);
}
