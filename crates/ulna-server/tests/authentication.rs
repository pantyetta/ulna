//! `radclient` against the real binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    fs,
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
};

use common::Server;

fn pipe(command: &mut Command, input: &str) -> (bool, String) {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("radclient is required: run `mise bootstrap packages apply`");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap(),
    )
}

fn radclient(address: SocketAddr, attributes: &str) -> String {
    let mut command = Command::new("radclient");
    command.args([
        "-x",
        "-r",
        "1",
        "-t",
        "5",
        &address.to_string(),
        "auth",
        "0123456789abcdef",
    ]);
    pipe(
        &mut command,
        &format!("{attributes}\nMessage-Authenticator = 0x00\n"),
    )
    .1
}

#[test]
fn radclient_authenticates_with_pap_and_chap() {
    let (ok, hash) = pipe(
        Command::new(env!("CARGO_BIN_EXE_ulna")).arg("hash-password"),
        "s3cret\n",
    );
    assert!(ok, "{hash}");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    let config = |include_user_name| {
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\ninclude_user_name = {include_user_name}\n\
             [[clients]]\nname = \"test\"\naddress = \"127.0.0.1\"\nsecret = \"0123456789abcdef\"\n\
             [[users]]\nname = \"hashed\"\npassword_hash = \"{}\"\n\
             [[users]]\nname = \"clear\"\npassword = \"s3cret\"\n",
            hash.trim()
        )
    };
    fs::write(&path, config(false)).unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();

    for (attributes, code, log) in [
        (
            "User-Name = hashed\nUser-Password = s3cret",
            "Accept",
            "method=\"pap\" result=\"accept\" reason=\"ok\"",
        ),
        (
            "User-Name = hashed\nUser-Password = wrong",
            "Reject",
            "reason=\"wrong_password\"",
        ),
        (
            "User-Name = clear\nUser-Password = s3cret",
            "Accept",
            "method=\"pap\" result=\"accept\"",
        ),
        (
            "User-Name = nobody\nUser-Password = s3cret",
            "Reject",
            "reason=\"unknown_user\"",
        ),
        (
            "User-Name = clear\nCHAP-Password = s3cret",
            "Accept",
            "method=\"chap\" result=\"accept\"",
        ),
        (
            "User-Name = clear\nCHAP-Password = wrong",
            "Reject",
            "reason=\"wrong_password\"",
        ),
        (
            "User-Name = hashed\nCHAP-Password = s3cret",
            "Reject",
            "reason=\"cleartext_required\"",
        ),
    ] {
        let output = radclient(address, attributes);
        assert!(
            output.contains(&format!("Received Access-{code}")),
            "{attributes}: {output}"
        );
        let line = server.wait_for(log);
        assert!(
            !line.contains("hashed") && !line.contains("nobody"),
            "user name leaked: {line}"
        );
    }

    fs::write(&path, config(true)).unwrap();
    server.signal("-HUP");
    server.wait_for("configuration reloaded");
    radclient(address, "User-Name = clear\nUser-Password = s3cret");
    server.wait_for("user=\"clear\"");
    assert!(!server.seen.contains("s3cret"));
}
