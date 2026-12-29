//! Drives the real binary with real signals.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, process::Command};

use common::Server;

fn config(filter: &str, extra: &str, secret: &str) -> String {
    format!(
        "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\nlog_filter = \"{filter}\"\n{extra}\n\
         [[clients]]\nname = \"a\"\naddress = \"192.0.2.1\"\nsecret = {secret}\n"
    )
}

#[test]
fn reloads_on_sighup_and_survives_bad_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    fs::write(&path, config("info", "", "\"hunter2\"")).unwrap();
    let mut server = Server::start(&path);
    server.wait_for("started");

    let two = config("info", "", "\"hunter2\"")
        + "[[clients]]\nname = \"b\"\naddress = \"192.0.2.2\"\nsecret = \"hunter2\"\n";
    fs::write(&path, two).unwrap();
    server.signal("-HUP");
    server.wait_for("configuration reloaded clients=2");

    fs::write(&path, config("info", "", "hunter2")).unwrap();
    server.signal("-HUP");
    server.wait_for("reload failed, keeping the current configuration");

    fs::remove_file(&path).unwrap();
    server.signal("-HUP");
    server.wait_for("reload failed, keeping the current configuration");

    // The endpoint cannot change; the log filter can, so "stopping" is hidden.
    let extra = "otlp_endpoint = \"http://127.0.0.1:1\"";
    fs::write(&path, config("warn", extra, "\"hunter2\"")).unwrap();
    server.signal("-HUP");
    server.wait_for("telemetry.otlp_endpoint");

    // Once the short-secret warning appears, the new filter is in place.
    server.wait_for("shorter than");
    server.signal("-TERM");
    assert!(server.child.wait().unwrap().success());
    let rest: String = server.lines.iter().collect();
    assert!(!rest.contains("stopping"), "{rest}");
    assert!(!format!("{}{rest}", server.seen).contains("hunter2"));
}

#[test]
fn invalid_configuration_stops_startup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    fs::write(&path, "[server]\nlisten = []\n").unwrap();
    for extra in [None, Some("--check")] {
        let out = Command::new(env!("CARGO_BIN_EXE_ulna"))
            .arg("--config")
            .arg(&path)
            .args(extra)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("server.listen is empty"));
    }
}
