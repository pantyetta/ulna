//! `radclient`, the test client of FreeRADIUS.

use std::{
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
};

pub fn pipe(command: &mut Command, input: &str) -> (bool, String) {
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

/// Asks whether the server is there.
pub fn status(address: SocketAddr) -> String {
    let mut command = Command::new("radclient");
    command.args(["-x", "-r", "1", "-t", "1", &address.to_string(), "status"]);
    command.arg("0123456789abcdef");
    pipe(&mut command, "Message-Authenticator = 0x00\n").1
}

pub fn radclient(address: SocketAddr, attributes: &str) -> String {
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

/// Reports a connection. One attempt, so that tests notice a missing reply.
pub fn acct(address: SocketAddr, attributes: &str) -> String {
    let mut command = Command::new("radclient");
    command.args(["-x", "-r", "1", "-t", "3", &address.to_string(), "acct"]);
    command.arg("0123456789abcdef");
    pipe(&mut command, attributes).1
}
