//! Sends real packets to the real binary.

use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    time::Duration,
};

use crate::server::Server;
use tempfile::TempDir;
use ulna_proto::*;

const SECRET: &str = "0123456789abcdef";

struct Setup {
    server: Server,
    address: SocketAddr,
    path: PathBuf,
    _dir: TempDir,
}

fn config(listen: &str, client: &str) -> String {
    format!(
        "[server]\nlisten = [{listen}]\n[telemetry]\nlog_filter = \"debug\"\n\
         [[clients]]\nname = \"test\"\nsecret = \"{SECRET}\"\n{client}\n"
    )
}

fn start(client: &str) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    fs::write(&path, config("\"127.0.0.1:0\"", client)).unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();
    Setup {
        server,
        address,
        path,
        _dir: dir,
    }
}

fn client(address: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}

fn recv(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = [0; MAX_PACKET_LEN];
    let len = socket.recv(&mut buffer).expect("no reply");
    buffer[..len].to_vec()
}

fn signed(identifier: u8, attributes: &[(AttributeType, &[u8])]) -> Vec<u8> {
    let mut b = RequestBuilder::new(identifier, [identifier; 16]);
    for (kind, value) in attributes {
        b.attribute(*kind, value).unwrap();
    }
    b.finish(SECRET.as_bytes())
}

/// Without a Message-Authenticator; `attributes` may be malformed.
fn unsigned(identifier: u8, attributes: &[u8]) -> Vec<u8> {
    let length = (20 + attributes.len() as u16).to_be_bytes();
    [&[1, identifier][..], &length, &[identifier; 16], attributes].concat()
}

/// Sends packets that must be ignored, then a good one: only that is answered.
fn assert_ignored(address: SocketAddr, packets: &[Vec<u8>]) {
    let socket = client(address);
    for p in packets {
        socket.send(p).unwrap();
    }
    socket.send(&signed(200, &[])).unwrap();
    assert_eq!(recv(&socket)[1], 200, "an earlier packet was answered");
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(socket.recv(&mut [0; 1]).is_err(), "more than one reply");
}

#[test]
fn rejects_with_a_valid_reply_and_copies_proxy_state() {
    let s = start("address = \"127.0.0.1\"");
    let socket = client(s.address);
    let request = signed(
        7,
        &[
            (AttributeType::PROXY_STATE, b"one"),
            (AttributeType::USER_NAME, b"nemo"),
            (AttributeType::PROXY_STATE, b"two"),
        ],
    );
    socket.send(&request).unwrap();
    let bytes = recv(&socket);
    let reply = Packet::parse(&bytes).unwrap();
    assert_eq!((reply.code, reply.identifier), (Code::ACCESS_REJECT, 7));
    assert_eq!(
        verify_response(&reply, &[7; 16], SECRET.as_bytes()),
        Ok(MessageAuthenticator::Valid)
    );
    let attributes: Vec<_> = reply.attributes().unwrap().iter().skip(1).collect();
    assert_eq!(
        attributes,
        [
            (AttributeType::PROXY_STATE, &b"one"[..]),
            (AttributeType::PROXY_STATE, b"two")
        ]
    );

    // A retransmission gets the same octets.
    socket.send(&request).unwrap();
    assert_eq!(recv(&socket), bytes);
}

#[test]
fn ignores_what_cannot_be_trusted() {
    let s = start("address = \"127.0.0.1\"");
    let mut forged = signed(4, &[]);
    *forged.last_mut().unwrap() ^= 1;
    let mut accounting = signed(5, &[]);
    accounting[0] = 4;
    assert_ignored(
        s.address,
        &[
            vec![],
            vec![1, 1, 0, 200],
            unsigned(2, &[1, 6, b'n', b'e', b'm', b'o']),
            unsigned(3, &[1, 1]),
            forged,
            accounting,
        ],
    );
    s.server.signal("-TERM");
    let log: String = s.server.lines.iter().map(|l| l + "\n").collect();
    for reason in [
        "malformed_packet",
        "missing_message_authenticator",
        "malformed_attributes",
        "invalid_message_authenticator",
        "unsupported_code",
    ] {
        assert!(log.contains(reason), "{reason} is not in {log}");
    }
}

fn status_query(identifier: u8, attributes: &[(AttributeType, &[u8])]) -> Vec<u8> {
    let mut b = RequestBuilder::status_server(identifier, [identifier; 16]);
    for (kind, value) in attributes {
        b.attribute(*kind, value).unwrap();
    }
    b.finish(SECRET.as_bytes())
}

#[test]
fn status_replies_carry_nothing_but_a_signature() {
    let s = start("address = \"127.0.0.1\"");
    let socket = client(s.address);
    let query = status_query(
        9,
        &[
            (AttributeType::USER_NAME, b"nemo"),
            (AttributeType::PROXY_STATE, b"one"),
        ],
    );
    socket.send(&query).unwrap();
    let bytes = recv(&socket);
    let reply = Packet::parse(&bytes).unwrap();
    assert_eq!((reply.code, reply.identifier), (Code::ACCESS_ACCEPT, 9));
    assert_eq!(
        verify_response(&reply, &[9; 16], SECRET.as_bytes()),
        Ok(MessageAuthenticator::Valid)
    );
    assert_eq!(reply.attributes().unwrap().iter().count(), 1);
}

#[test]
fn unsigned_status_queries_are_ignored() {
    // Even where Access-Request needs no signature.
    let s = start("address = \"127.0.0.1\"\nrequire_message_authenticator = false");
    let mut missing = unsigned(1, &[]);
    missing[0] = 12;
    let mut malformed = unsigned(2, &[1, 1]);
    malformed[0] = 12;
    let mut forged = status_query(3, &[]);
    *forged.last_mut().unwrap() ^= 1;
    assert_ignored(s.address, &[missing, malformed, forged]);
}

#[test]
fn status_server_can_be_turned_off() {
    let off = "status_server = false";
    let s = start(&format!("address = \"127.0.0.1\"\n{off}"));
    assert_ignored(s.address, &[status_query(1, &[])]);
    let text = config("\"127.0.0.1:0\"", "address = \"127.0.0.1\"");
    fs::write(
        &s.path,
        text.replacen("[telemetry]", &format!("{off}\n[telemetry]"), 1),
    )
    .unwrap();
    let mut server = Server::start(&s.path);
    assert_ignored(server.wait_for_address(), &[status_query(1, &[])]);
}

#[test]
fn ignores_unknown_clients() {
    let mut s = start("address = \"127.0.0.9\"");
    client(s.address).send(&signed(1, &[])).unwrap();
    let line = s.server.wait_for("reason=\"unknown_client\"");
    assert!(
        line.contains(" WARN ") && line.contains("peer=127.0.0.1 "),
        "{line}"
    );
}

#[test]
fn warns_once_about_a_client_by_its_name_only() {
    let s = start("address = \"127.0.0.1\"");
    let mut forged = signed(1, &[(AttributeType::USER_NAME, b"nemo")]);
    *forged.last_mut().unwrap() ^= 1;
    assert_ignored(s.address, &[forged.clone(), forged]);
    s.server.signal("-TERM");
    let lines: Vec<_> = (s.server.lines.iter())
        .filter(|l| l.contains("reason=\"invalid_message_authenticator\""))
        .collect();
    let warnings: Vec<_> = lines.iter().filter(|l| l.contains(" WARN ")).collect();
    assert_eq!((lines.len(), warnings.len()), (2, 1), "{lines:?}");
    assert!(warnings[0].contains("client=\"test\""), "{lines:?}");
    for private in ["127.0.0.1", "nemo"] {
        assert!(lines.iter().all(|l| !l.contains(private)), "{lines:?}");
    }
}

#[test]
fn legacy_clients_may_omit_the_message_authenticator_except_for_eap() {
    let s = start("address = \"127.0.0.1\"\nrequire_message_authenticator = false");
    let socket = client(s.address);
    for (id, attributes) in [(1, &[1, 3, b'a'][..]), (2, &[1, 1])] {
        socket.send(&unsigned(id, attributes)).unwrap();
        let bytes = recv(&socket);
        assert_eq!((bytes[0], bytes[1]), (Code::ACCESS_REJECT.0, id));
    }
    assert_ignored(s.address, &[unsigned(3, &[79, 7, 2, 0, 0, 5, 1])]);
}

#[test]
fn reload_moves_the_listener_or_changes_nothing() {
    let mut s = start("address = \"127.0.0.1\"");
    let client_config = "address = \"127.0.0.1\"";

    // One good address and one that is taken: neither may be applied.
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen = format!("\"127.0.0.2:0\", \"{}\"", taken.local_addr().unwrap());
    fs::write(&s.path, config(&listen, client_config)).unwrap();
    s.server.signal("-HUP");
    s.server.wait_for("reload failed");
    let socket = client(s.address);
    socket.send(&signed(1, &[])).unwrap();
    assert_eq!(recv(&socket)[1], 1);

    fs::write(&s.path, config("\"127.0.0.2:0\"", client_config)).unwrap();
    s.server.signal("-HUP");
    let moved = s.server.wait_for_address();
    s.server.wait_for("configuration reloaded");
    let socket = client(moved);
    socket.send(&signed(2, &[])).unwrap();
    assert_eq!(recv(&socket)[1], 2);
    // The old port is closed once its reader is gone.
    let old = s.address;
    let closed = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        UdpSocket::bind(old).is_ok()
    });
    assert!(closed, "still listening on {old}");
}
