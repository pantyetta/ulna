//! Drives the real binary with real signals.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

struct Server {
    child: Child,
    lines: Receiver<String>,
    seen: String,
}

impl Server {
    fn start(config: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ulna"))
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            stderr
                .lines()
                .map_while(Result::ok)
                .try_for_each(|l| tx.send(l))
        });
        Self {
            child,
            lines,
            seen: String::new(),
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([name, &self.child.id().to_string()])
            .status();
        assert!(status.unwrap().success());
    }

    /// Reads up to the line containing `text`; returns everything read.
    fn wait_for(&mut self, text: &str) -> String {
        let mut read = String::new();
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("no {text:?} after:\n{}{read}", self.seen));
            read.push_str(&line);
            read.push('\n');
            if line.contains(text) {
                self.seen.push_str(&read);
                return read;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config(filter: &str, extra: &str, secret: &str) -> String {
    format!(
        "[server]\nlisten = [\"127.0.0.1:1812\"]\n[telemetry]\nlog_filter = \"{filter}\"\n{extra}\n\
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
