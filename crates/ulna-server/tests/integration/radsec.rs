//! RADIUS over TLS. The clients of others cannot do that, so they go through a
//! relay, which changes nothing: inside TLS, the packets are the usual ones.

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    path::Path,
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned,
    SupportedProtocolVersion,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};
use tempfile::TempDir;
use ulna_proto::*;

use crate::{
    certificates::{Ca, ca, crl, leaf},
    database::{port, sql, table},
    eapol::eapol_test_with,
    radclient::run_radclient,
    server::Server,
};

const SECRET: &[u8] = b"radsec";
const CLIENTS: &str = r#"
[[radsec.clients]]
name = "first"
certificate_name = "good.example"

[[radsec.clients]]
name = "second"
certificate_name = "revoked.example"

[[radsec.clients]]
name = "elsewhere"
certificate_name = "elsewhere.example"
address = "192.0.2.0/24"
"#;

struct Setup {
    dir: TempDir,
    server: Server,
    address: SocketAddr,
    ca: Ca,
}

fn write_config(dir: &Path, radsec: &str, rest: &str) {
    let config = format!(
        r#"
[server]
listen = []

[telemetry]
log_filter = "debug"

[radsec]
listen = ["127.0.0.1:0"]
certificate_file = "server.pem"
private_key_file = "server.key"
client_ca_file = "ca.pem"
crl_files = ["ca.crl"]
{radsec}

[[users]]
name = "alice"
password = "wonderland"

{rest}
"#
    );
    fs::write(dir.join("ulna.toml"), config).unwrap();
}

fn start_with(radsec: &str, rest: &str) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (own, other) = (ca(d, "ca"), ca(d, "other-ca"));
    for (serial, name) in ["server", "good", "revoked", "unknown", "elsewhere"]
        .into_iter()
        .enumerate()
    {
        leaf(d, &own, name, serial as u64 + 1);
    }
    leaf(d, &other, "stranger", 1);
    crl(d, &own, &[3]);
    write_config(d, radsec, rest);
    let mut server = Server::start(&d.join("ulna.toml"));
    let line = server.wait_for("listening for RadSec address=");
    let address = line.trim_end().rsplit_once('=').unwrap().1.parse().unwrap();
    Setup {
        dir,
        server,
        address,
        ca: own,
    }
}

fn start() -> Setup {
    start_with(CLIENTS, "")
}

type Stream = StreamOwned<ClientConnection, TcpStream>;

fn settings(
    dir: &Path,
    certificate: Option<&str>,
    version: &'static SupportedProtocolVersion,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let ca = CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap();
    roots.add(ca).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match certificate {
        None => builder.with_no_client_auth(),
        Some(name) => {
            let chain = CertificateDer::pem_file_iter(dir.join(format!("{name}.pem")))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let key = PrivateKeyDer::from_pem_file(dir.join(format!("{name}.key"))).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
    };
    config.alpn_protocols = vec![b"radius/1.0".to_vec()];
    Arc::new(config)
}

fn open(address: SocketAddr, settings: &Arc<ClientConfig>) -> Stream {
    let name = "server.example".try_into().unwrap();
    let connection = ClientConnection::new(Arc::clone(settings), name).unwrap();
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    StreamOwned::new(connection, socket)
}

impl Setup {
    fn connect(&self, certificate: &str) -> Stream {
        let settings = settings(self.dir.path(), Some(certificate), &TLS13);
        open(self.address, &settings)
    }

    fn reload(&mut self) {
        self.server.signal("-HUP");
        self.server.wait_for("configuration reloaded");
    }
}

fn receive(stream: &mut Stream) -> std::io::Result<Vec<u8>> {
    let mut packet = vec![0; 4];
    stream.read_exact(&mut packet)?;
    let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    packet.resize(length, 0);
    stream.read_exact(&mut packet[4..])?;
    Ok(packet)
}

fn ask(stream: &mut Stream, request: &[u8]) -> std::io::Result<Vec<u8>> {
    stream.write_all(request)?;
    receive(stream)
}

fn login(identifier: u8, user: &str, password: &[u8]) -> Vec<u8> {
    let authenticator = [identifier; 16];
    let mut request = RequestBuilder::new(identifier, authenticator);
    let hidden = encrypt_user_password(password, SECRET, &authenticator).unwrap();
    for (kind, value) in [
        (AttributeType::USER_NAME, user.as_bytes()),
        (AttributeType::USER_PASSWORD, hidden.as_slice()),
    ] {
        request.attribute(kind, value).unwrap();
    }
    request.finish(SECRET)
}

fn status(identifier: u8) -> Vec<u8> {
    RequestBuilder::status_server(identifier, [identifier; 16]).finish(SECRET)
}

/// Whether the client gets a reply on a new connection.
fn is_served(address: SocketAddr, settings: &Arc<ClientConfig>) -> bool {
    ask(&mut open(address, settings), &status(0)).is_ok()
}

fn assert_closed(stream: &mut Stream) {
    let started = Instant::now();
    assert!(stream.read(&mut [0]).map_or(true, |length| length == 0));
    assert!(started.elapsed() < Duration::from_secs(4), "still open");
}

/// Lets clients that know only UDP use a connection. The shared secret is
/// "radsec" on both sides.
fn relay(mut stream: Stream) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buffer = [0; MAX_PACKET_LEN];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
            let Ok(reply) = ask(&mut stream, &buffer[..length]) else {
                return;
            };
            socket.send_to(&reply, peer).unwrap();
        }
    });
    address
}

fn radclient(address: SocketAddr, command: &str, attributes: &str) -> String {
    let mut program = Command::new("radclient");
    program.args(["-x", "-r", "1", "-t", "5", &address.to_string()]);
    program.args([command, "radsec"]);
    run_radclient(&mut program, attributes)
}

#[test]
fn borders_of_packets_do_not_matter() {
    let setup = start();
    for version in [&TLS13, &TLS12] {
        let settings = settings(setup.dir.path(), Some("good"), version);
        let mut stream = open(setup.address, &settings);
        assert_eq!(ask(&mut stream, &status(1)).unwrap()[..2], [2, 1]);
        assert_eq!(stream.conn.alpn_protocol(), Some(&b"radius/1.0"[..]));
        // One packet in many records.
        for part in login(2, "alice", b"wonderland").chunks(3) {
            stream.write_all(part).unwrap();
            stream.flush().unwrap();
        }
        assert_eq!(receive(&mut stream).unwrap()[..2], [2, 2]);
        // Many packets in one record. The replies may come in any order.
        let requests: Vec<_> = (10..60).flat_map(|id| login(id, "alice", b"no")).collect();
        stream.write_all(&requests).unwrap();
        let mut replies: Vec<_> = (10..60)
            .map(|_| receive(&mut stream).unwrap())
            .map(|reply| (reply[1], reply[0]))
            .collect();
        replies.sort_unstable();
        assert_eq!(replies, (10..60).map(|id| (id, 3)).collect::<Vec<_>>());
    }
}

#[test]
fn only_known_certificates_are_served() {
    let mut setup = start();
    for (certificate, expected) in [
        (Some("good"), true),
        (Some("revoked"), false),
        (Some("unknown"), false),
        (Some("elsewhere"), false),
        (Some("stranger"), false),
        (None, false),
    ] {
        for version in [&TLS13, &TLS12] {
            let settings = settings(setup.dir.path(), certificate, version);
            let served = is_served(setup.address, &settings);
            assert_eq!(served, expected, "{certificate:?} {version:?}");
        }
    }
    setup
        .server
        .wait_for("no RadSec client has the name in the certificate");
    setup
        .server
        .wait_for("this RadSec client may not connect from here");
}

#[test]
fn resumed_connections_are_served_too() {
    let setup = start();
    for version in [&TLS13, &TLS12] {
        let settings = settings(setup.dir.path(), Some("good"), version);
        for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut stream = open(setup.address, &settings);
            ask(&mut stream, &status(1)).unwrap();
            assert_eq!(stream.conn.handshake_kind(), Some(expected));
        }
    }
}

#[test]
fn violations_end_the_connection() {
    let setup = start();
    let mut forged = login(1, "alice", b"wonderland");
    forged[25] ^= 1;
    let mut attribute = login(1, "alice", b"wonderland");
    let length = attribute.len();
    attribute[length - 17] = 1;
    for bad in [
        &[1, 1, 0, 19][..],
        &[1, 1, 16, 1],
        &forged,
        &attribute,
        b"GET / HTTP/1.1\r\n\r\n",
    ] {
        let mut stream = setup.connect("good");
        ask(&mut stream, &status(1)).unwrap();
        stream.write_all(bad).unwrap();
        assert_closed(&mut stream);
    }
}

#[test]
fn unwanted_requests_are_refused_and_others_ignored() {
    let setup = start();
    let mut stream = setup.connect("good");
    for code in [4, 40, 43] {
        let mut request = vec![code, code, 0, 20];
        request.extend([7; 16]);
        let reply = ask(&mut stream, &request).unwrap();
        assert_eq!(reply[..2], [52, code]);
        let packet = Packet::parse(&reply).unwrap();
        let attributes = packet.attributes().unwrap();
        let first = |kind| attributes.first(kind).unwrap().to_vec();
        assert_eq!(first(AttributeType::ERROR_CAUSE), 406u32.to_be_bytes());
        assert_eq!(first(AttributeType::EXTENDED_1), [4, 0, 0, 0, code]);
    }
    for code in [2, 5, 52, 200] {
        let mut request = vec![code, 1, 0, 20];
        request.extend([7; 16]);
        stream.write_all(&request).unwrap();
    }
    assert_eq!(ask(&mut stream, &status(9)).unwrap()[..2], [2, 9]);
}

#[test]
fn a_reload_ends_only_connections_that_are_no_longer_allowed() {
    let mut setup = start();
    let mut stream = setup.connect("good");
    ask(&mut stream, &status(1)).unwrap();

    setup.reload();
    ask(&mut stream, &status(2)).unwrap();

    crl(setup.dir.path(), &setup.ca, &[2, 3]);
    setup.reload();
    assert!(ask(&mut stream, &status(3)).is_err(), "revoked");
    setup.server.wait_for("the certificate is not valid");

    crl(setup.dir.path(), &setup.ca, &[3]);
    setup.reload();
    let mut stream = setup.connect("good");
    ask(&mut stream, &status(4)).unwrap();
    write_config(setup.dir.path(), "", "");
    setup.reload();
    assert!(ask(&mut stream, &status(5)).is_err(), "removed");
}

#[test]
fn the_number_of_connections_is_limited() {
    let mut setup = start_with(&format!("max_connections = 1\n{CLIENTS}"), "");
    let settings = settings(setup.dir.path(), Some("good"), &TLS13);
    let mut stream = open(setup.address, &settings);
    ask(&mut stream, &status(1)).unwrap();
    assert!(!is_served(setup.address, &settings));
    setup.server.wait_for("too many RadSec connections");
    ask(&mut stream, &status(2)).unwrap();
    drop(stream);
    setup.server.wait_for("RadSec connection closed");
    // The place is free a moment after the message.
    thread::sleep(Duration::from_millis(100));
    assert!(is_served(setup.address, &settings));
}

#[test]
#[ignore = "needs a database"]
fn a_stop_answers_what_was_asked_before() {
    sql("postgres", "CREATE DATABASE slow");
    sql(
        "slow",
        "CREATE TABLE ulna_users (name text, encrypted_password text, vlan integer);
         CREATE TABLE ulna_devices (mac text, vlan integer);
         GRANT SELECT ON ulna_users, ulna_devices TO ulna",
    );
    let database = format!("{}timeout_ms = 10000\n", table("slow", port()));
    let mut setup = start_with(CLIENTS, &database);
    setup.server.wait_for("database ready");
    let mut stream = setup.connect("good");
    let lock = thread::spawn(|| {
        sql(
            "slow",
            "BEGIN; LOCK TABLE ulna_users; SELECT pg_sleep(2); COMMIT",
        )
    });
    let locked = "SELECT count(*) FROM pg_locks WHERE mode = 'AccessExclusiveLock' \
                  AND relation = 'ulna_users'::regclass";
    while sql("slow", locked) == "0" {
        assert!(!lock.is_finished(), "never locked");
    }
    // The status comes first, because the login waits for the table.
    let requests = [login(2, "nobody", b"s3cret"), status(1)].concat();
    assert_eq!(ask(&mut stream, &requests).unwrap()[..2], [2, 1]);
    setup.server.signal("-TERM");
    assert_eq!(receive(&mut stream).unwrap()[..2], [3, 2]);
    assert_closed(&mut stream);
    assert!(setup.server.child.wait().unwrap().success());
}

const EAP: &str = "[eap]\nmethods = [\"ttls\"]\ncertificate_file = \"server.pem\"\n\
                   private_key_file = \"server.key\"\n";
const TTLS: &str = "eap=TTLS\nidentity=\"anonymous\"\nanonymous_identity=\"anonymous\"\n\
                    phase2=\"auth=PAP\"\npassword=\"wonderland\"";

#[test]
fn clients_of_others_work() {
    let setup = start_with(CLIENTS, EAP);
    let address = relay(setup.connect("good"));
    let output = radclient(
        address,
        "auth",
        "User-Name = alice\nUser-Password = wonderland\n",
    );
    assert!(output.contains("Received Access-Accept"), "{output}");
    let network = TTLS.replacen("anonymous", "alice", 1);
    let (success, output) = eapol(&setup, address, &network, &[]);
    assert!(success, "{output}");
}

fn eapol(setup: &Setup, address: SocketAddr, network: &str, more: &[&str]) -> (bool, String) {
    let arguments = [&["-s", "radsec"], more].concat();
    eapol_test_with(setup.dir.path(), address, network, true, "", &arguments)
}

#[test]
#[ignore = "needs a database"]
fn connections_are_recorded_with_the_name_inside_eap() {
    let accounting = format!(
        "{EAP}{}[accounting]\nkeep_days = 30\n",
        table("radius", port())
    );
    let mut setup = start_with(CLIENTS, &accounting);
    setup.server.wait_for("accounting ready");
    let address = relay(setup.connect("good"));
    let network = TTLS.replacen("anonymous", "alice", 1);
    let (success, output) = eapol(&setup, address, &network, &[]);
    assert!(success, "{output}");
    let class = (output.split("Attribute 25 (Class) length=").nth(1))
        .and_then(|rest| rest.split("Value: ").nth(1)?.split_whitespace().next())
        .unwrap_or_else(|| panic!("no Class: {output}"));
    let report = format!(
        "Acct-Status-Type = Start\nAcct-Session-Id = r1\nNAS-Identifier = radsec\n\
         User-Name = anonymous\nClass = 0x{class}\n"
    );
    let output = radclient(address, "acct", &report);
    assert!(output.contains("Received Accounting-Response"), "{output}");
    let row = sql(
        "radius",
        "SELECT client, user_name FROM ulna_sessions WHERE nas = 'radsec'",
    );
    assert_eq!(row, "first|alice");
}

#[test]
#[ignore = "needs a database"]
fn clients_can_be_in_the_database() {
    let database = table("radius", port());
    let mut setup = start_with("clients_in_database = true", &database);
    let read = "read the clients in the database";
    setup.server.wait_for(read);
    let settings = settings(setup.dir.path(), Some("good"), &TLS13);
    assert!(!is_served(setup.address, &settings));
    let change = |statement: &str| sql("radius", statement);
    change(
        "INSERT INTO ulna_radsec_clients (name, certificate_name, address)
         VALUES ('stored', '*.example', '127.0.0.0/8')",
    );
    setup.server.wait_for(read);
    let mut stream = open(setup.address, &settings);
    ask(&mut stream, &status(1)).unwrap();
    change("DELETE FROM ulna_radsec_clients");
    setup.server.wait_for(read);
    assert!(ask(&mut stream, &status(2)).is_err());
}
