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
