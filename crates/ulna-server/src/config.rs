//! The configuration. A [`Config`] is always fully valid.
//!
//! Error messages never quote the file, because the offending line may hold a
//! shared secret.

mod error;
mod file;
mod validate;

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    path::Path,
    sync::Arc,
};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretSlice};
use serde::Deserialize;
use zeroize::Zeroizing;

pub use self::error::{ConfigError, Problems};
use self::file::RawConfig;
use crate::directory::Directory;

/// RFC 2865 section 3: secrets SHOULD be at least 16 octets.
const RECOMMENDED_SECRET_LEN: usize = 16;

/// The configuration in use. Take one snapshot with `load_full` per packet and
/// keep it until the reply is sent, so a reload never changes it midway.
pub type SharedConfig = Arc<ArcSwap<Config>>;

#[derive(Debug)]
pub struct Config {
    pub server: Server,
    pub telemetry: Telemetry,
    pub health: Option<HealthEndpoint>,
    pub directory: Directory,
    /// `None` rejects every EAP request but those of devices.
    pub eap: Option<Eap>,
    /// Longest prefix first, so the first match is the most specific.
    clients: Vec<Arc<Client>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: NonZeroUsize,
    pub worker_threads: Option<NonZeroUsize>,
    /// Whether to answer Status-Server at all.
    #[serde(default = "default_true")]
    pub status_server: bool,
}

/// HTTP for load balancers and container platforms.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HealthEndpoint {
    pub listen: SocketAddr,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Telemetry {
    pub otlp_endpoint: Option<String>,
    pub log_filter: String,
    pub include_user_name: bool,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            log_filter: "info".into(),
            include_user_name: false,
        }
    }
}

#[derive(Debug)]
pub struct Eap {
    pub session: ulna_eap::Config,
    accepts_revoked: bool,
    offers_md5: bool,
}

#[derive(Debug)]
pub struct Client {
    pub name: String,
    pub network: IpNet,
    pub secret: SecretSlice<u8>,
    pub require_message_authenticator: bool,
    /// Whether a User-Name that is a MAC address means a device.
    pub mac_authentication: bool,
    /// Whether to answer its Status-Server.
    pub status_server: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_inflight() -> NonZeroUsize {
    const { NonZeroUsize::new(4096).unwrap() }
}

impl Config {
    #[cfg(test)]
    pub(crate) fn for_test(session: ulna_eap::Config) -> Self {
        Self {
            server: Server {
                listen: Vec::new(),
                max_inflight: default_max_inflight(),
                worker_threads: None,
                status_server: true,
            },
            telemetry: Telemetry::default(),
            health: None,
            directory: Directory::default(),
            eap: Some(Eap {
                session,
                accepts_revoked: false,
                offers_md5: false,
            }),
            clients: Vec::new(),
        }
    }

    /// Reads the file and everything it refers to. Blocks on file I/O.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|source| ConfigError::Read {
                path: path.into(),
                source,
            })?;
        let raw: RawConfig = toml::from_str(&text).map_err(|e| ConfigError::Syntax {
            path: path.into(),
            line: line_of(&text, e.span().map_or(0, |s| s.start)),
            message: e.message().to_owned(),
        })?;
        validate::validate(raw, path.parent().unwrap_or(Path::new("."))).map_err(|problems| {
            ConfigError::Invalid {
                path: path.into(),
                problems: Problems(problems),
            }
        })
    }

    #[must_use]
    pub fn clients(&self) -> &[Arc<Client>] {
        &self.clients
    }

    /// The most specific client for a source address.
    #[must_use]
    pub fn client_for(&self, source: IpAddr) -> Option<&Arc<Client>> {
        // Dual-stack sockets report IPv4 peers as ::ffff:a.b.c.d.
        let source = source.to_canonical();
        self.clients.iter().find(|c| c.network.contains(&source))
    }

    /// Settings that are valid but probably not what was meant.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.clients.is_empty() {
            warnings.push("no clients are configured: every request will be discarded".into());
        }
        if self.eap.as_ref().is_some_and(|e| e.accepts_revoked) {
            warnings.push("eap.tls.crl_files is empty: revoked certificates are accepted".into());
        }
        if self.eap.as_ref().is_some_and(|e| e.offers_md5) {
            warnings.push(
                "eap.methods has \"md5\": it does not protect passwords; use it on wires only"
                    .into(),
            );
        }
        if (self.directory.database.as_ref()).is_some_and(ulna_database::Database::is_exposed) {
            warnings.push(
                "database: password hashes cross the network; add sslmode=verify-full to the URL"
                    .into(),
            );
        }
        if !self.directory.devices.is_empty() && !self.clients.iter().any(|c| c.mac_authentication)
        {
            warnings.push("devices are of no use: no client has mac_authentication".into());
        }
        for c in &self.clients {
            if c.secret.expose_secret().len() < RECOMMENDED_SECRET_LEN {
                warnings.push(format!(
                    "client {:?}: the secret is shorter than {RECOMMENDED_SECRET_LEN} octets",
                    c.name
                ));
            }
        }
        warnings
    }
}

fn line_of(text: &str, offset: usize) -> usize {
    1 + text.bytes().take(offset).filter(|b| *b == b'\n').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "[server]\nlisten = [\"127.0.0.1:1812\"]\n";

    fn load(text: &str) -> Result<Config, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("key"), "from-a-file-0123456789\n").unwrap();
        let path = dir.path().join("ulna.toml");
        fs::write(&path, text).unwrap();
        Config::load(&path)
    }

    fn client(name: &str, address: &str) -> String {
        format!(
            "[[clients]]\nname = \"{name}\"\naddress = \"{address}\"\nsecret = \"0123456789abcdef\"\n"
        )
    }

    fn error(text: &str) -> String {
        load(text).unwrap_err().to_string()
    }

    #[test]
    fn example_file_is_valid() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config/ulna.example.toml"
        );
        let config = Config::load(Path::new(path)).unwrap();
        assert!(config.warnings().is_empty());
    }

    #[test]
    fn message_authenticator_is_required_by_default() {
        let config = load(&format!("{SERVER}{}", client("a", "192.0.2.1"))).unwrap();
        assert!(config.clients()[0].require_message_authenticator);
    }

    #[test]
    fn most_specific_client_wins() {
        let text = [
            SERVER,
            &client("wide", "192.0.2.0/24"),
            &client("host", "192.0.2.7"),
        ]
        .concat();
        let config = load(&text).unwrap();
        let name = |ip: &str| {
            config
                .client_for(ip.parse().unwrap())
                .map(|c| c.name.as_str())
        };
        assert_eq!(name("192.0.2.7"), Some("host"));
        assert_eq!(name("::ffff:192.0.2.7"), Some("host"));
        assert_eq!(name("192.0.2.8"), Some("wide"));
        assert_eq!(name("198.51.100.1"), None);
    }

    #[test]
    fn secret_file_is_relative_and_loses_its_line_ending() {
        let text = format!(
            "{SERVER}[[clients]]\nname = \"a\"\naddress = \"192.0.2.1\"\nsecret_file = \"key\"\n"
        );
        let config = load(&text).unwrap();
        assert_eq!(
            config.clients()[0].secret.expose_secret(),
            b"from-a-file-0123456789"
        );
    }

    #[test]
    fn reports_every_problem_at_once() {
        let text = [
            "[server]\nlisten = []\n[telemetry]\nlog_filter = \"a=b=c\"\n",
            &client("a", "192.0.2.1/24"),
            &client("b", "nonsense"),
            &client("unknown", "192.0.2.3"),
            &client("c", "192.0.2.4"),
            &client("c", "192.0.2.4"),
            "[[clients]]\nname = \"d\"\naddress = \"192.0.2.5\"\nsecret = \"\"\n",
            "[[clients]]\nname = \"e\"\naddress = \"192.0.2.6\"\n",
            "[[clients]]\nname = \"f\"\naddress = \"192.0.2.7\"\nsecret_file = \"missing\"\n",
        ]
        .concat();
        let e = error(&text);
        for expected in [
            "listen is empty",
            "log_filter",
            "did you mean 192.0.2.0/24?",
            "\"nonsense\" is not",
            "must not be empty or \"unknown\"",
            "already used",
            "defined twice",
            "the secret is empty",
            "exactly one of",
            "cannot read secret_file",
        ] {
            assert!(e.contains(expected), "missing {expected:?} in {e}");
        }
    }

    #[test]
    fn unknown_settings_are_rejected_with_a_line_number() {
        let e = error(&format!("{SERVER}max_inflght = 1\n"));
        assert!(
            e.contains("ulna.toml:3:") && e.contains("max_inflght"),
            "{e}"
        );
    }

    #[test]
    fn secrets_never_appear_in_errors_or_debug_output() {
        let head = format!("{SERVER}[[clients]]\nname = \"a\"\naddress = \"192.0.2.1\"\n");
        for line in [
            "secret = \"hunter2",
            "secret = 'hunter2' x",
            "secret = [\"hunter2\"]",
            "secret = hunter2",
            "secret = { hunter2 = 1 }",
            "secret = \"x\"\n[[users]]\nname = \"u\"\npassword_hash = \"hunter2\"",
            "secret = \"x\"\n[[users]]\nname = \"u\"\npassword = [\"hunter2\"]",
        ] {
            let e = load(&format!("{head}{line}\n")).unwrap_err();
            assert!(!format!("{e} {e:?}").contains("hunter2"), "{line}: {e:?}");
        }
        let config = load(&format!(
            "{head}secret = \"hunter2\"\n[[users]]\nname = \"u\"\npassword = \"hunter2\"\n"
        ))
        .unwrap();
        assert!(!format!("{config:?} {:?}", config.warnings()).contains("hunter2"));
    }

    #[test]
    fn devices_need_a_client_that_vouches_for_them() {
        let config = |devices: &str, enabled: bool| {
            let client = client("a", "192.0.2.1");
            load(&format!(
                "{SERVER}{client}mac_authentication = {enabled}\n{devices}"
            ))
        };
        let device = |mac: &str| format!("[[devices]]\nmac = \"{mac}\"\n");
        let one = device("00:11:22:aa:bb:cc");
        assert!(config(&one, true).unwrap().warnings().is_empty());
        assert!(config(&one, false).unwrap().warnings()[0].contains("mac_authentication"));
        for (devices, expected) in [
            (
                format!("{one}{}", device("0011.22AA.BBCC")),
                "defined twice",
            ),
            (device("printer"), "not a MAC address"),
        ] {
            let error = config(&devices, true).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn md5_needs_no_certificate_but_a_warning() {
        let config = load(&format!("{SERVER}[eap]\nmethods = [\"md5\"]\n")).unwrap();
        assert!(config.warnings().iter().any(|w| w.contains("wires only")));
        assert!(
            error(&format!("{SERVER}[eap]\nmethods = [\"ttls\"]\n")).contains("certificate_file")
        );
    }

    #[test]
    fn database_settings_are_checked_without_quoting_them() {
        let safe = "postgres://u:s3cret@127.0.0.1/r";
        let database = |table: &str| load(&format!("{SERVER}[database]\n{table}\n"));
        assert!(database(&format!("url = \"{safe}\"")).is_ok());
        let exposed = database("url = \"postgres://u:s3cret@db.example/r\"").unwrap();
        assert!(exposed.warnings().iter().any(|w| w.contains("verify-full")));
        for (table, expected) in [
            ("", "exactly one of url and url_file"),
            ("url = \"s3cret\"", "must begin with"),
            ("url_file = \"key\"", "must begin with"),
            ("url_file = \"missing\"", "cannot read url_file"),
            ("url = \"postgres://h\"\nmax_connections = 0", "nonzero"),
        ] {
            let error = database(table).unwrap_err().to_string();
            assert!(
                error.contains(expected) && !error.contains("s3cret"),
                "{error}"
            );
        }
    }

    #[test]
    fn eap_needs_certificates_that_fit_its_methods() {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["radius.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        fs::write(dir.path().join("server.pem"), certificate.pem()).unwrap();
        fs::write(dir.path().join("server.key"), key.serialize_pem()).unwrap();
        let load = |methods: &str, tls: &str| {
            let path = dir.path().join("ulna.toml");
            let text = format!(
                "[server]\nlisten = [\"127.0.0.1:1812\"]\n[eap]\nmethods = {methods}\n\
                 certificate_file = \"server.pem\"\nprivate_key_file = \"server.key\"\n{tls}"
            );
            fs::write(&path, text).unwrap();
            Config::load(&path)
        };
        let ca = "[eap.tls]\nclient_ca_file = \"server.pem\"\n";
        let unchecked = |config: Config| config.warnings().iter().any(|w| w.contains("crl_files"));
        assert!(!unchecked(load(r#"["ttls"]"#, "").unwrap()));
        assert!(unchecked(load(r#"["ttls", "tls"]"#, ca).unwrap()));
        load(r#"["peap"]"#, "").unwrap();
        load(r#"["peap"]"#, "[eap.peap]\nrequire_crypto_binding = true\n").unwrap();
        for (methods, tls, expected) in [
            ("[]", "", "methods is empty"),
            (r#"["ttls", "ttls"]"#, "", "same method twice"),
            (r#"["tls"]"#, "", "[eap.tls] is needed"),
            (r#"["ttls"]"#, ca, "[eap.tls] is needed"),
            (r#"["gtc"]"#, "", "unknown variant"),
            (r#"["ttls"]"#, "[eap.peap]\n", "[eap.peap] is of no use"),
            (
                r#"["tls"]"#,
                "[eap.tls]\nclient_ca_file = \"server.key\"\n",
                "client_ca_file holds no valid PEM",
            ),
        ] {
            let error = load(methods, tls).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}
