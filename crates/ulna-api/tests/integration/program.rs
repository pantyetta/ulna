//! Running programs.

use std::{
    env,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

pub fn setting(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set: use `mise run test-database`"))
}

/// A program that is stopped at the end.
pub struct Program {
    pub child: Child,
    lines: Receiver<String>,
    pub seen: String,
}

impl Program {
    pub fn start(program: &str, config: &Path) -> Self {
        let mut child = Command::new(program)
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            let mut lines = stderr.lines().map_while(Result::ok);
            lines.try_for_each(|line| tx.send(line))
        });
        Self {
            child,
            lines,
            seen: String::new(),
        }
    }

    pub fn wait_for(&mut self, text: &str) -> String {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(10));
            let line = line.unwrap_or_else(|_| panic!("no {text:?} after:\n{}", self.seen));
            self.seen.push_str(&line);
            self.seen.push('\n');
            if line.contains(text) {
                return line;
            }
        }
    }

    pub fn address(&mut self) -> String {
        let line = self.wait_for("listening");
        line.rsplit_once("address=").unwrap().1.trim().to_owned()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn piped(command: &mut Command, input: &str) -> String {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
}

/// Runs `radclient -x`. Rarely it ends at once without a word about the reply,
/// as if all was well; only then it is run again.
pub fn radclient(arguments: &[&str], input: &str) -> String {
    let mut output = String::new();
    for _ in 0..3 {
        output = piped(Command::new("radclient").arg("-x").args(arguments), input);
        if output.contains("Received ") || output.contains("No reply") {
            break;
        }
    }
    output
}
