//! Runs the real binary.

use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

pub struct Server {
    pub child: Child,
    pub lines: Receiver<String>,
    pub seen: String,
}

impl Server {
    pub fn start(config: &Path) -> Self {
        Self::start_with(config, &[])
    }

    pub fn start_with(config: &Path, environment: &[(&str, &Path)]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ulna"))
            .arg("--config")
            .arg(config)
            .envs(environment.iter().copied())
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

    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([name, &self.child.id().to_string()])
            .status();
        assert!(status.unwrap().success());
    }

    /// Reads up to the line containing `text`; returns everything read.
    pub fn wait_for(&mut self, text: &str) -> String {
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

impl Server {
    /// The address behind the next "listening" line; tests listen on port 0.
    pub fn wait_for_address(&mut self) -> SocketAddr {
        let read = self.wait_for(" listening address=");
        read.trim_end().rsplit_once('=').unwrap().1.parse().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let rest: Vec<_> = self.lines.iter().collect();
            eprintln!("ulna said:\n{}{}", self.seen, rest.join("\n"));
        }
    }
}
