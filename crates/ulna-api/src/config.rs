//! The configuration. Error messages never quote the file, because the
//! offending line may hold a password.

use std::{
    fmt, fs,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rustls::ServerConfig;
use serde::{Deserialize, Deserializer, de::Error as _};
use ulna_database::{Database, Keys, Options};
use zeroize::Zeroizing;

use crate::{tls::server_config, tokens::Tokens};

pub struct Config {
    pub listen: SocketAddr,
    pub tls: Option<Arc<ServerConfig>>,
    pub database: Database,
    pub keys: Arc<Keys>,
    pub tokens: Tokens,
    pub telemetry: ulna_telemetry::Config,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: RawServer,
    database: RawDatabase,
    #[serde(default)]
    tokens: Vec<RawToken>,
    #[serde(default)]
    telemetry: RawTelemetry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    listen: SocketAddr,
    certificate_file: Option<PathBuf>,
    private_key_file: Option<PathBuf>,
    #[serde(default)]
    allow_plaintext: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDatabase {
    url: Option<RawSecret>,
    url_file: Option<PathBuf>,
    clients_key_file: PathBuf,
    #[serde(default = "default_max_connections")]
    max_connections: NonZeroU32,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawToken {
    name: String,
    sha256: RawSecret,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTelemetry {
    otlp_endpoint: Option<String>,
    log_filter: String,
}

impl Default for RawTelemetry {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            log_filter: "info".into(),
        }
    }
}

struct RawSecret(Zeroizing<String>);

impl<'de> Deserialize<'de> for RawSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // The default error quotes the value.
        String::deserialize(d)
            .map(|s| Self(s.into()))
            .map_err(|_| D::Error::custom("expected a string"))
    }
}

fn default_max_connections() -> NonZeroU32 {
    const { NonZeroU32::new(5).unwrap() }
}

fn default_timeout_ms() -> NonZeroU64 {
    const { NonZeroU64::new(5000).unwrap() }
}

impl Config {
    /// Reads the file and everything it refers to.
    pub fn load(path: &Path) -> Result<Self, String> {
        let at = |problem: &dyn fmt::Display| format!("{}: {problem}", path.display());
        let text = fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|e| at(&e))?;
        let raw: RawConfig = toml::from_str(&text).map_err(|e| {
            let before = text.bytes().take(e.span().map_or(0, |s| s.start));
            let line = 1 + before.filter(|b| *b == b'\n').count();
            at(&format!("line {line}: {}", e.message()))
        })?;
        let base = path.parent().unwrap_or(Path::new("."));
        raw.validate(base).map_err(|e| at(&e))
    }
}

impl RawConfig {
    fn validate(self, base: &Path) -> Result<Config, String> {
        let mut tokens = Tokens::default();
        for token in self.tokens {
            tokens
                .insert(&token.name, &token.sha256.0)
                .map_err(|e| format!("token {:?}: {e}", token.name))?;
        }
        if tokens.is_empty() {
            return Err("there are no [[tokens]]: nobody could use the API".into());
        }
        ulna_telemetry::validate_log_filter(&self.telemetry.log_filter)
            .map_err(|e| format!("telemetry.log_filter: {e}"))?;
        let (database, keys) = self.database.validate(base)?;
        Ok(Config {
            listen: self.server.listen,
            tls: self.server.validate(base)?,
            database,
            keys: Arc::new(keys),
            tokens,
            telemetry: ulna_telemetry::Config {
                service_name: "ulna-api".into(),
                service_version: crate::VERSION.into(),
                otlp_endpoint: self.telemetry.otlp_endpoint,
                log_filter: self.telemetry.log_filter,
            },
        })
    }
}

impl RawServer {
    fn validate(&self, base: &Path) -> Result<Option<Arc<ServerConfig>>, String> {
        match (&self.certificate_file, &self.private_key_file) {
            (Some(certificate), Some(private_key)) => {
                let certificate = read(base, "certificate_file", certificate)?;
                let private_key = read(base, "private_key_file", private_key)?;
                let config = server_config(&certificate, &private_key);
                config
                    .map(|c| Some(Arc::new(c)))
                    .map_err(|e| format!("server: {e}"))
            }
            (None, None) if self.listen.ip().is_loopback() || self.allow_plaintext => Ok(None),
            (None, None) => Err(
                "server: passwords would cross the network in the clear. Set certificate_file \
                 and private_key_file, or allow_plaintext = true behind a proxy with TLS"
                    .into(),
            ),
            _ => Err("server: set both certificate_file and private_key_file".into()),
        }
    }
}

impl RawDatabase {
    fn validate(self, base: &Path) -> Result<(Database, Keys), String> {
        let url = match (self.url, self.url_file) {
            (Some(url), None) => url.0,
            (None, Some(file)) => {
                let url = read(base, "url_file", &file)?;
                let url = std::str::from_utf8(&url).map_err(|_| "database: url_file: not UTF-8")?;
                Zeroizing::new(url.trim_end().to_owned())
            }
            _ => return Err("database: set exactly one of url and url_file".into()),
        };
        let database = Database::new(&Options {
            url: url.as_str().into(),
            max_connections: self.max_connections,
            timeout: Duration::from_millis(self.timeout_ms.get()),
            keys: None,
        });
        let database = database.map_err(|e| format!("database: {e}"))?;
        let keys = read(base, "clients_key_file", &self.clients_key_file)?;
        let keys = Keys::parse(&keys).map_err(|e| format!("database: clients_key_file: {e}"))?;
        Ok((database, keys))
    }
}

/// Relative to the directory of the configuration file.
fn read(base: &Path, name: &str, file: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = base.join(file);
    fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATABASE: &str = "[database]\nurl = \"postgres://u:hunter2@127.0.0.1/r\"\n\
                            clients_key_file = \"key\"\n";
    const TOKEN: &str = "[[tokens]]\nname = \"ui\"\nsha256 = \
                         \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n";

    fn load(text: &str) -> Result<Config, String> {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["api.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        for (name, content) in [
            ("a.toml", text),
            ("key", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
            ("api.pem", &certificate.pem()),
            ("api.key", &key.serialize_pem()),
        ] {
            fs::write(dir.path().join(name), content).unwrap();
        }
        Config::load(&dir.path().join("a.toml"))
    }

    #[test]
    fn example_file_is_valid() {
        let example = include_str!("../../../config/ulna-api.example.toml");
        let config = load(&example.replace("secrets/clients-key", "key")).unwrap();
        assert!(config.tls.is_none());
    }

    #[test]
    fn plaintext_stays_on_this_host_unless_allowed() {
        let server = |lines: &str| load(&format!("[server]\n{lines}\n{DATABASE}{TOKEN}"));
        let tls = "certificate_file = \"api.pem\"\nprivate_key_file = \"api.key\"";
        let public = "listen = \"0.0.0.0:8443\"";
        assert!(server("listen = \"127.0.0.1:8080\"").unwrap().tls.is_none());
        assert!(server(&format!("{public}\n{tls}")).unwrap().tls.is_some());
        assert!(server(&format!("{public}\nallow_plaintext = true")).is_ok());
        for (lines, expected) in [
            (public.to_owned(), "in the clear"),
            (
                format!("{public}\ncertificate_file = \"api.pem\""),
                "set both",
            ),
        ] {
            let error = server(&lines).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn mistakes_are_reported_without_secrets() {
        let server = "[server]\nlisten = \"127.0.0.1:0\"\n";
        for (text, expected) in [
            (format!("{server}{DATABASE}"), "no [[tokens]]"),
            (format!("{server}{DATABASE}{TOKEN}{TOKEN}"), "used twice"),
            (
                format!("{server}{DATABASE}[[tokens]]\nname = \"ui\"\nsha256 = \"hunter2\"\n"),
                "64 hexadecimal",
            ),
            (
                format!("{server}{DATABASE}[[tokens]]\nname = \"ui\"\nsha256 = [\"hunter2\"]\n"),
                "expected a string",
            ),
            (
                format!("{server}[database]\nclients_key_file = \"key\"\n{TOKEN}"),
                "exactly one",
            ),
            (
                format!("{server}{DATABASE}{TOKEN}").replace("\"key\"", "\"api.key\""),
                "clients_key_file",
            ),
            (format!("{server}{DATABASE}{TOKEN}[other]\n"), "line 9"),
        ] {
            let error = load(&text).err().unwrap();
            assert!(
                error.contains(expected) && !error.contains("hunter2"),
                "{error}"
            );
        }
    }
}
