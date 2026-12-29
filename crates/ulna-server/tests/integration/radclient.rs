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

/// Runs `radclient -x`. On a busy computer it rarely ends at once without a word
/// about the reply, as if all was well; only then it is run again.
pub fn run_radclient(command: &mut Command, input: &str) -> String {
    let mut output = String::new();
    for _ in 0..3 {
        output = pipe(command, input).1;
        if output.contains("Received ") || output.contains("No reply") {
            break;
        }
    }
    output
}

/// Asks whether the server is there.
pub fn status(address: SocketAddr) -> String {
    let mut command = Command::new("radclient");
    command.args(["-x", "-r", "1", "-t", "1", &address.to_string(), "status"]);
    command.arg("0123456789abcdef");
    run_radclient(&mut command, "Message-Authenticator = 0x00\n")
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
    run_radclient(
        &mut command,
        &format!("{attributes}\nMessage-Authenticator = 0x00\n"),
    )
}

/// Reports a connection. One attempt, so that tests notice a missing reply.
pub fn acct(address: SocketAddr, attributes: &str) -> String {
    let mut command = Command::new("radclient");
    command.args(["-x", "-r", "1", "-t", "3", &address.to_string(), "acct"]);
    command.arg("0123456789abcdef");
    run_radclient(&mut command, attributes)
}
