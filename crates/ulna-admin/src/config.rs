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

use axum::http::{HeaderName, Uri};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::{Deserialize, Deserializer, de::Error as _};
use zeroize::Zeroizing;

use crate::{
    store, telemetry,
    tls::server_config,
    ulna_api::{self, UlnaApi},
    web::Web,
};

pub struct Config {
    pub listen: SocketAddr,
    pub tls: Option<Arc<ServerConfig>>,
    /// Without a path, as in the header `Origin`.
    pub origin: String,
    pub address_header: Option<HeaderName>,
    pub web: Option<Web>,
    pub database: store::Options,
    pub ulna_api: UlnaApi,
    pub telemetry: telemetry::Config,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: RawServer,
    database: RawDatabase,
    ulna_api: RawUlnaApi,
    #[serde(default)]
    telemetry: RawTelemetry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    listen: SocketAddr,
    public_url: String,
    certificate_file: Option<PathBuf>,
    private_key_file: Option<PathBuf>,
    #[serde(default)]
    allow_plaintext: bool,
    client_address_header: Option<String>,
    web_directory: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDatabase {
    url: Option<RawSecret>,
    url_file: Option<PathBuf>,
    #[serde(default = "default_max_connections")]
    max_connections: NonZeroU32,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUlnaApi {
    url: String,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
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
        let (raw, base) = RawConfig::load(path)?;
        raw.validate(base)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Only how to reach the database: the command line needs no more.
    pub fn load_database(path: &Path) -> Result<store::Options, String> {
        let (raw, base) = RawConfig::load(path)?;
        raw.database
            .validate(base)
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

impl RawConfig {
    fn load(path: &Path) -> Result<(Self, &Path), String> {
        let at = |problem: &dyn fmt::Display| format!("{}: {problem}", path.display());
        let text = fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|e| at(&e))?;
        let raw = toml::from_str(&text).map_err(|e| {
            let before = text.bytes().take(e.span().map_or(0, |s| s.start));
            let line = 1 + before.filter(|b| *b == b'\n').count();
            at(&format!("line {line}: {}", e.message()))
        })?;
        Ok((raw, path.parent().unwrap_or(Path::new("."))))
    }

    fn validate(self, base: &Path) -> Result<Config, String> {
        telemetry::validate_log_filter(&self.telemetry.log_filter)
            .map_err(|e| format!("telemetry.log_filter: {e}"))?;
        let server = self.server;
        let address_header = (server.client_address_header.as_deref())
            .map(HeaderName::try_from)
            .transpose()
            .map_err(|e| format!("server: client_address_header: {e}"))?;
        let web = (server.web_directory.as_ref())
            .map(|directory| Web::load(&base.join(directory)))
            .transpose()
            .map_err(|e| format!("server: web_directory: {e}"))?;
        Ok(Config {
            listen: server.listen,
            tls: server.tls(base)?,
            origin: origin(&server.public_url)?,
            address_header,
            web,
            database: self.database.validate(base)?,
            ulna_api: self.ulna_api.validate(base)?,
            telemetry: telemetry::Config {
                otlp_endpoint: self.telemetry.otlp_endpoint,
                log_filter: self.telemetry.log_filter,
            },
        })
    }
}

/// As browsers write it: in lower case, and without the usual port.
fn origin(url: &str) -> Result<String, String> {
    let problem = "server: public_url must be like https://admin.example.com";
    let uri: Uri = url.to_ascii_lowercase().parse().map_err(|_| problem)?;
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return Err(problem.into());
    };
    let usual = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err(problem.into()),
    };
    if uri.path() != "/" || uri.query().is_some() || authority.as_str().contains('@') {
        return Err(problem.into());
    }
    let port = authority.port_u16().filter(|port| *port != usual);
    let port = port.map(|port| format!(":{port}")).unwrap_or_default();
    Ok(format!("{scheme}://{}{port}", authority.host()))
}

impl RawServer {
    fn tls(&self, base: &Path) -> Result<Option<Arc<ServerConfig>>, String> {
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
    fn validate(self, base: &Path) -> Result<store::Options, String> {
        let url = match (self.url, self.url_file) {
            (Some(url), None) => url.0,
            (None, Some(file)) => line(base, "url_file", &file)?,
            _ => return Err("database: set exactly one of url and url_file".into()),
        };
        let timeout = Duration::from_millis(self.timeout_ms.get());
        store::Options::new(&url, self.max_connections, timeout)
            .map_err(|e| format!("database: {e}"))
    }
}

impl RawUlnaApi {
    fn validate(self, base: &Path) -> Result<UlnaApi, String> {
        let ca = match &self.ca_file {
            None => None,
            Some(file) => {
                let pem = read(base, "ca_file", file)?;
                let certificates = CertificateDer::pem_slice_iter(&pem)
                    .map(|c| c.map(CertificateDer::into_owned))
                    .collect::<Result<_, _>>();
                Some(certificates.map_err(|e| format!("ulna_api: ca_file: {e}"))?)
            }
        };
        let token = line(base, "token_file", &self.token_file)?;
        if token.is_empty() {
            return Err("ulna_api: token_file is empty".into());
        }
        let options = ulna_api::Options {
            url: self.url,
            token: token.to_string(),
            ca,
        };
        UlnaApi::new(options).map_err(|e| format!("ulna_api: {e}"))
    }
}

/// Relative to the directory of the configuration file.
fn read(base: &Path, name: &str, file: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = base.join(file);
    fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))
}

/// A secret in a file of its own, which editors like to end with a newline.
fn line(base: &Path, name: &str, file: &Path) -> Result<Zeroizing<String>, String> {
    let content = read(base, name, file)?;
    let text = std::str::from_utf8(&content).map_err(|_| format!("{name}: not UTF-8"))?;
    Ok(Zeroizing::new(text.trim_end().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REST: &str = "[database]\nurl = \"postgres://u:hunter2@127.0.0.1/a\"\n\
                        [ulna_api]\nurl = \"https://api.example\"\ntoken_file = \"token\"\n";

    fn load(text: &str) -> Result<Config, String> {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["admin.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        for (name, content) in [
            ("a.toml", text),
            ("token", "ulna_hunter2\n"),
            ("index.html", ""),
            ("cert.pem", &certificate.pem()),
            ("cert.key", &key.serialize_pem()),
        ] {
            fs::write(dir.path().join(name), content).unwrap();
        }
        Config::load(&dir.path().join("a.toml"))
    }

    #[test]
    fn example_file_is_valid() {
        let example = include_str!("../../../config/ulna-admin.example.toml");
        let example = example
            .replace("secrets/ulna-api-token", "token")
            .replace("/usr/share/ulna-admin/web", ".");
        let config = load(&example).unwrap();
        assert!(config.tls.is_none() && config.web.is_some());
    }

    #[test]
    fn origins_are_what_browsers_send() {
        for (url, expected) in [
            ("https://Admin.example.com", "https://admin.example.com"),
            (
                "https://admin.example.com:443/",
                "https://admin.example.com",
            ),
            (
                "https://admin.example.com:8443",
                "https://admin.example.com:8443",
            ),
            ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
            ("http://[::1]:80", "http://[::1]"),
        ] {
            assert_eq!(origin(url).as_deref(), Ok(expected));
        }
        for url in [
            "",
            "admin.example.com",
            "https://a/b",
            "https://u@a",
            "ftp://a",
        ] {
            assert!(origin(url).is_err(), "{url}");
        }
    }

    #[test]
    fn plaintext_stays_on_this_host_unless_allowed() {
        let server = |lines: &str| {
            load(&format!(
                "[server]\npublic_url = \"https://a\"\n{lines}\n{REST}"
            ))
        };
        let public = "listen = \"0.0.0.0:8443\"";
        let tls = "certificate_file = \"cert.pem\"\nprivate_key_file = \"cert.key\"";
        assert!(server("listen = \"127.0.0.1:3000\"").unwrap().tls.is_none());
        assert!(server(&format!("{public}\n{tls}")).unwrap().tls.is_some());
        assert!(server(&format!("{public}\nallow_plaintext = true")).is_ok());
        let error = server(public).err().unwrap();
        assert!(error.contains("in the clear"), "{error}");
    }

    #[test]
    fn mistakes_are_reported_without_secrets() {
        let server = "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"http://a\"\n";
        for (text, expected) in [
            (format!("{server}{REST}[other]\n"), "line 9"),
            (
                format!("{server}web_directory = \"no\"\n{REST}"),
                "web_directory",
            ),
            (
                format!("{server}{REST}").replace("postgres:", "mysql:"),
                "must be like postgres:",
            ),
            (
                format!("{server}{REST}")
                    .replace("\"postgres", "[\"hunter2\", \"")
                    .replace("0.1/a\"", "0.1/a\"]"),
                "expected a string",
            ),
            (
                format!("{server}{REST}").replace("https://api.example", "https://api.example/v1"),
                "must not have a path",
            ),
        ] {
            let error = load(&text).err().unwrap();
            assert!(
                error.contains(expected) && !error.contains("hunter2"),
                "{error}"
            );
        }
    }
}
