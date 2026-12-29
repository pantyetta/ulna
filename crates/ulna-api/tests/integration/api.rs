//! `ulna-api`, and `curl` to use it.

use std::{fs, process::Command};

use serde_json::Value;
use tempfile::TempDir;

use crate::program::{Program, piped, setting};

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

pub struct Api {
    pub program: Program,
    pub port: String,
    pub token: String,
    pub dir: TempDir,
}

impl Api {
    pub fn start() -> Self {
        Self::start_with("")
    }

    /// With more settings, for `[telemetry]`.
    pub fn start_with(telemetry: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let made = Command::new(env!("CARGO_BIN_EXE_ulna-api"))
            .arg("new-token")
            .output()
            .unwrap();
        let made = String::from_utf8(made.stdout).unwrap();
        let [token, hash] = [1, 3].map(|n| made.lines().nth(n).unwrap().trim().to_owned());
        let database = database("ulna_api:may-write");
        for (name, content) in [
            ("clients-key", KEY),
            ("api.pem", &certificate.pem()),
            ("api.key", &key.serialize_pem()),
            (
                "ulna-api.toml",
                &format!(
                    "[server]\nlisten = \"0.0.0.0:0\"\ncertificate_file = \"api.pem\"\n\
                     private_key_file = \"api.key\"\n{database}\
                     [[tokens]]\nname = \"tests\"\nsha256 = \"{hash}\"\n[telemetry]\n{telemetry}\n"
                ),
            ),
        ] {
            fs::write(dir.path().join(name), content).unwrap();
        }
        let config = dir.path().join("ulna-api.toml");
        let mut program = Program::start(env!("CARGO_BIN_EXE_ulna-api"), &config);
        let address = program.address();
        let port = address.rsplit_once(':').unwrap().1.to_owned();
        Self {
            program,
            port,
            token,
            dir,
        }
    }

    pub fn curl(&self, method: &str, path: &str, body: &str, more: &[&str]) -> (u16, Value) {
        let mut command = Command::new("curl");
        command
            .args([
                "-sS",
                "-m",
                "10",
                "-X",
                method,
                "-w",
                "\n%{http_code}",
                "--cacert",
            ])
            .arg(self.dir.path().join("api.pem"))
            .args(["-H", &format!("Authorization: Bearer {}", self.token)])
            .args(more)
            .args(["--data-binary", "@-"])
            .arg(format!("https://localhost:{}{path}", self.port));
        let output = piped(&mut command, body);
        let (body, status) = output.rsplit_once('\n').unwrap();
        let status = status.parse().unwrap_or_else(|_| panic!("{output}"));
        let body = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        };
        (status, body)
    }

    /// With a body.
    pub fn call(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        self.curl(method, path, &body.to_string(), &[])
    }

    pub fn get(&self, path: &str) -> (u16, Value) {
        self.curl("GET", path, "", &[])
    }

    /// Leaves an entry alone that exists already.
    pub fn create(&self, path: &str, body: &Value) -> (u16, Value) {
        self.curl("PUT", path, &body.to_string(), &["-H", "If-None-Match: *"])
    }

    pub fn delete(&self, path: &str) -> u16 {
        self.curl("DELETE", path, "", &[]).0
    }
}

pub fn database(login: &str) -> String {
    format!(
        "[database]\nurl = \"postgres://{login}@127.0.0.1:{}/api?sslmode=verify-full\
         &sslrootcert={}\"\nclients_key_file = \"clients-key\"\n",
        setting("ULNA_TEST_DATABASE_PORT"),
        setting("ULNA_TEST_DATABASE_CA")
    )
}
