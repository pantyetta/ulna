//! Whether others can see that the server works.

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    time::{Duration, Instant},
};

use crate::{
    database::{port, sql, table},
    radclient::{radclient, status},
    server::Server,
};

fn start(dir: &Path, database: &str) -> (Server, SocketAddr, SocketAddr) {
    let path = dir.join("ulna.toml");
    fs::write(
        &path,
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[health]\nlisten = \"127.0.0.1:0\"\n{database}\
             [[clients]]\nname = \"test\"\naddress = \"127.0.0.1\"\n\
             secret = \"0123456789abcdef\"\n\
             [[users]]\nname = \"emergency\"\npassword = \"s3cret\"\n"
        ),
    )
    .unwrap();
    let mut server = Server::start(&path);
    let radius = server.wait_for_address();
    let line = server.wait_for("answering health checks address=");
    let http = line.trim_end().rsplit_once('=').unwrap().1.parse();
    (server, radius, http.unwrap())
}

fn get(address: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response.split_whitespace().nth(1).unwrap().to_owned()
}

fn wait_until_ready_is(address: SocketAddr, expected: &str) {
    let start = Instant::now();
    while get(address, "/ready") != expected {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "never {expected}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn answers_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, _, http) = start(dir.path(), "");
    wait_until_ready_is(http, "200");
    assert_eq!(get(http, "/live"), "200");
    assert_eq!(get(http, "/"), "404");
}

#[test]
fn radclient_can_ask_for_the_status() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, radius, http) = start(dir.path(), "");
    wait_until_ready_is(http, "200");
    let output = status(radius);
    assert!(output.contains("Received Access-Accept"), "{output}");
}

#[test]
#[ignore = "needs a database"]
fn a_server_without_its_database_is_alive_but_not_ready() {
    sql("postgres", "CREATE DATABASE health");
    sql(
        "health",
        "CREATE TABLE ulna_users (name text, password_hash text, nt_hash text, password text,
             vlan integer);
         CREATE TABLE ulna_devices (mac text, vlan integer);
         GRANT SELECT ON ulna_users, ulna_devices TO ulna",
    );
    let dir = tempfile::tempdir().unwrap();
    let (mut server, radius, http) = start(dir.path(), &table("health", port()));
    wait_until_ready_is(http, "200");
    assert!(status(radius).contains("Received Access-Accept"));

    sql("health", "ALTER TABLE ulna_users RENAME TO away");
    wait_until_ready_is(http, "503");
    server.wait_for("database not ready");
    assert_eq!(get(http, "/live"), "200");
    assert!(!status(radius).contains("Received"));
    // Still does what it can.
    let login = "User-Name = emergency\nUser-Password = s3cret";
    assert!(radclient(radius, login).contains("Received Access-Accept"));

    sql("health", "ALTER TABLE away RENAME TO ulna_users");
    wait_until_ready_is(http, "200");
    server.wait_for("database ready");
    assert!(status(radius).contains("Received Access-Accept"));
}
