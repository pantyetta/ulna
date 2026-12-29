//! Interoperability with FreeRADIUS `radclient`, run as a separate process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::{
    io::Write,
    net::UdpSocket,
    process::{Command, Stdio},
    time::Duration,
};

use ulna_proto::*;

const SECRET: &str = "interop-secret-0123";

/// Answers one request from radclient, signing with `reply_secret`.
fn exchange(password: &str, reply_secret: &str) -> (Vec<u8>, bool, String) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut child = Command::new("radclient")
        .args(["-x", "-r", "1", "-t", "1"])
        .args([&socket.local_addr().unwrap().to_string(), "auth", SECRET])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("radclient is required: run `mise bootstrap packages apply`");
    let input =
        format!("User-Name = nemo\nUser-Password = \"{password}\"\nMessage-Authenticator = 0x00\n");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();

    let mut buffer = [0; MAX_PACKET_LEN];
    let (len, peer) = socket.recv_from(&mut buffer).unwrap();
    let request = Packet::parse(&buffer[..len]).unwrap();
    assert_eq!(
        request.verify_message_authenticator(SECRET.as_bytes()),
        Ok(MessageAuthenticator::Valid)
    );
    assert_eq!(
        request.verify_message_authenticator(b"wrong"),
        Err(IntegrityError::Mismatch)
    );
    let attributes = request.attributes().unwrap();
    assert_eq!(
        attributes.first(AttributeType::USER_NAME),
        Some(&b"nemo"[..])
    );
    let hidden = attributes.first(AttributeType::USER_PASSWORD).unwrap();
    let plain = decrypt_user_password(hidden, SECRET.as_bytes(), &request.authenticator).unwrap();

    let mut reply = ResponseBuilder::new(Code::ACCESS_ACCEPT, &request);
    reply
        .attribute(AttributeType::REPLY_MESSAGE, b"welcome nemo")
        .unwrap();
    socket
        .send_to(&reply.finish(reply_secret.as_bytes()), peer)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (
        plain.to_vec(),
        out.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[test]
fn radclient_accepts_our_reply() {
    // Two User-Password blocks.
    let (password, ok, output) = exchange("a password over 16 octets", SECRET);
    assert_eq!(password, b"a password over 16 octets");
    assert!(
        ok && output.contains("Access-Accept") && output.contains("welcome nemo"),
        "{output}"
    );
}

#[test]
fn radclient_rejects_a_reply_signed_with_another_secret() {
    let (_, ok, output) = exchange("arctangent", "another-secret");
    assert!(!ok, "{output}");
}
