//! The configuration. A [`Config`] is always fully valid.
//!
//! Error messages never quote the file, because the offending line may hold a
//! shared secret.

mod error;
mod file;
mod validate;

use std::{fs, net::SocketAddr, num::NonZeroUsize, path::Path, sync::Arc};

use secrecy::SecretSlice;
use serde::Deserialize;
use ulna_database::{Database, Keys};
use ulna_telemetry::metrics::Metrics;
use zeroize::Zeroizing;

pub use self::error::{ConfigError, Problems};
use self::file::RawConfig;
use crate::{
    clients::{ClientTable, RECOMMENDED_SECRET_LEN},
    directory::Directory,
    expiry::Expiry,
    listener::{Endpoint, radsec::tls::Tls},
    shared::Shared,
};

/// The configuration in use. Take one snapshot with `load` per packet and
/// keep it until the reply is sent, so a reload never changes it midway.
pub type SharedConfig = Arc<Shared<Config>>;

#[derive(Debug)]
pub struct Config {
    pub server: Server,
    pub telemetry: Telemetry,
    pub health: Option<HealthEndpoint>,
    pub directory: Directory,
    /// `None` listens to no reports about connections.
    pub accounting: Option<Accounting>,
    /// `None` accepts no RadSec connections.
    pub radsec: Option<RadSec>,
    /// `None` rejects every EAP request but those of devices.
    pub eap: Option<Eap>,
    pub clients: ClientTable,
    /// For the secrets in the database, if there is one.
    pub keys: Option<Arc<Keys>>,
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

/// Recording connections (design 0016).
#[derive(Debug)]
pub struct Accounting {
    pub listen: Vec<SocketAddr>,
    /// How long connections are kept after their end. There is no default:
    /// they are personal data, so somebody has to decide (design 0017).
    pub keep_days: i32,
    /// How often clients are asked to report, in seconds.
    pub interim_interval: Option<u32>,
    pub max_inflight: NonZeroUsize,
    /// The one of the directory, but with connections of its own, so that
    /// authentication never waits for accounting.
    pub database: Database,
}

/// RADIUS over TLS (design 0018).
#[derive(Debug)]
pub struct RadSec {
    pub listen: Vec<SocketAddr>,
    pub max_connections: NonZeroUsize,
    pub tls: Tls,
    /// The file. A secret that the clients do not know (design 0016 section 5).
    pub private_key: SecretSlice<u8>,
    /// Whether to look for clients there, too.
    pub clients_in_database: bool,
    expiry: Expiry,
    accepts_revoked: bool,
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
    expiry: Expiry,
    accepts_revoked: bool,
    offers_md5: bool,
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
            accounting: None,
            radsec: None,
            eap: Some(Eap {
                session,
                expiry: Expiry::default(),
                accepts_revoked: false,
                offers_md5: false,
            }),
            clients: ClientTable::default(),
            keys: None,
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

    /// Everywhere to wait for clients.
    #[must_use]
    pub fn listen(&self) -> Vec<Endpoint> {
        let accounting = self.accounting.iter().flat_map(|a| &a.listen);
        let radsec = self.radsec.iter().flat_map(|r| &r.listen);
        let udp = self.server.listen.iter().chain(accounting);
        udp.map(|a| Endpoint::Udp(*a))
            .chain(radsec.map(|a| Endpoint::RadSec(*a)))
            .collect()
    }

    /// The settings for accounting if that is what this address is for.
    #[must_use]
    pub fn accounting_on(&self, address: SocketAddr) -> Option<&Accounting> {
        (self.accounting.as_ref()).filter(|a| a.listen.contains(&address))
    }

    /// When the files in use end.
    pub fn report_expiry(&self, metrics: &Metrics) {
        let eap = self.eap.as_ref().map(|e| e.expiry);
        let radsec = self.radsec.as_ref().map(|r| r.expiry);
        let expiries = [("eap", eap), ("radsec", radsec)];
        metrics.certificate_expiries(
            (expiries.into_iter())
                .flat_map(|(used_for, expiry)| expiry.into_iter().flat_map(|e| e.of(used_for))),
        );
    }

    /// Settings that are valid but probably not what was meant.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.clients.is_empty() && self.directory.database.is_none() {
            warnings.push("no clients are configured: every request will be discarded".into());
        }
        if self.eap.as_ref().is_some_and(|e| e.accepts_revoked) {
            warnings.push("eap.tls.crl_files is empty: revoked certificates are accepted".into());
        }
        if self.radsec.as_ref().is_some_and(|r| r.accepts_revoked) {
            warnings.push(
                "radsec.crl_files is empty: clients with revoked certificates may connect".into(),
            );
        }
        for name in self.clients.with_both_ways() {
            warnings.push(format!(
                "client {name:?} may also use UDP: remove it from [[clients]] once it uses RadSec"
            ));
        }
        if self.eap.as_ref().is_some_and(|e| e.offers_md5) {
            warnings.push(
                "eap.methods has \"md5\": it does not protect passwords; use it on wires only"
                    .into(),
            );
        }
        if (self.directory.database.as_ref()).is_some_and(ulna_database::Database::is_exposed) {
            warnings.push(
                "database: passwords cross the network; add sslmode=verify-full to the URL".into(),
            );
        }
        if !self.directory.devices.is_empty()
            && self.directory.database.is_none()
            && !self.clients.iter().any(|c| c.mac_authentication)
        {
            warnings.push("devices are of no use: no client has mac_authentication".into());
        }
        for client in self.clients.by_address().filter(|c| c.has_short_secret()) {
            warnings.push(format!(
                "client {:?}: the secret is shorter than {RECOMMENDED_SECRET_LEN} octets",
                client.name
            ));
        }
        warnings
    }
}

fn line_of(text: &str, offset: usize) -> usize {
    1 + text.bytes().take(offset).filter(|b| *b == b'\n').count()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    const SERVER: &str = "[server]\nlisten = [\"127.0.0.1:1812\"]\n";

    fn load(text: &str) -> Result<Config, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("key"), "from-a-file-0123456789\n").unwrap();
        fs::write(
            dir.path().join("database-key"),
            format!("{}=", "A".repeat(43)),
        )
        .unwrap();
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
        assert!(
            config
                .clients
                .iter()
                .next()
                .unwrap()
                .require_message_authenticator
        );
    }

    #[test]
    fn secret_file_is_relative_and_loses_its_line_ending() {
        let text = format!(
            "{SERVER}[[clients]]\nname = \"a\"\naddress = \"192.0.2.1\"\nsecret_file = \"key\"\n"
        );
        let config = load(&text).unwrap();
        assert_eq!(
            config.clients.iter().next().unwrap().secret.expose_secret(),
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
    fn radsec_problems_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ulna.toml");
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = (rcgen::CertificateParams::new(["a.example".to_owned()]).unwrap())
            .self_signed(&key)
            .unwrap();
        fs::write(dir.path().join("cert"), certificate.pem()).unwrap();
        fs::write(dir.path().join("key"), key.serialize_pem()).unwrap();
        let load = |listen: &str, key: &str, rest: &str| {
            let text = format!(
                "[server]\nlisten = []\n[radsec]\nlisten = [{listen}]\n\
                 certificate_file = \"cert\"\nprivate_key_file = \"{key}\"\n\
                 client_ca_file = \"cert\"\n{rest}"
            );
            fs::write(&path, text).unwrap();
            Config::load(&path)
        };
        let client = |name: &str, certificate: &str| {
            format!("[[radsec.clients]]\nname = \"{name}\"\ncertificate_name = \"{certificate}\"\n")
        };
        let listen = "\"127.0.0.1:2083\"";
        let both = client("a", "a.example") + &self::client("a", "192.0.2.1");
        let config = load(listen, "key", &both).unwrap();
        let warnings = config.warnings().join("\n");
        assert!(warnings.contains("radsec.crl_files is empty"), "{warnings}");
        assert!(warnings.contains("may also use UDP"), "{warnings}");
        assert!(!warnings.contains("shorter than"), "{warnings}");
        assert!(!format!("{config:?}").contains("PRIVATE"));

        let clients = [
            client("a", "a.example"),
            client("a", "A.example"),
            client("b", "*"),
            client("unknown", "b.example"),
            client("c", "c.example") + "address = \"x\"\n",
        ]
        .concat();
        for (listen, key, rest, expected) in [
            ("", "key", "", "radsec: listen is empty"),
            (listen, "cert", "", "private_key_file holds no valid PEM"),
            (listen, "missing", "", "cannot read private_key_file"),
            (
                listen,
                "key",
                "crl_files = [\"cert\"]",
                "crl_files holds no",
            ),
            (listen, "key", &clients, "is already used"),
            (listen, "key", &clients, "\"a\" is defined twice"),
            (listen, "key", &clients, "not a DNS name"),
            (listen, "key", &clients, "must not be empty or"),
            (listen, "key", &clients, "\"x\" is not an IP address"),
        ] {
            let e = load(listen, key, rest).unwrap_err().to_string();
            assert!(e.contains(expected), "missing {expected:?} in {e}");
        }
    }

    #[test]
    fn accounting_needs_a_database_and_ports_of_its_own() {
        let e = error(&format!(
            "{SERVER}[accounting]\nlisten = []\nkeep_days = 0\ninterim_interval = 59\n"
        ));
        for expected in [
            "listen is empty",
            "needs [database]",
            "at least 60",
            "keep_days must be",
        ] {
            assert!(e.contains(expected), "missing {expected:?} in {e}");
        }
        let accounting = "[database]\nurl = \"postgres://u@h/r\"\nkey_file = \"database-key\"\n\
                          [accounting]\nkeep_days = 1\n";
        let text = "[server]\nlisten = [\"127.0.0.1:1812\"]\n";
        let e = error(&format!(
            "{text}{accounting}listen = [\"127.0.0.1:1812\"]\n"
        ));
        assert!(e.contains("two listen settings have 127.0.0.1:1812"), "{e}");
        let config = load(&format!(
            "{text}{accounting}listen = [\"127.0.0.1:1813\"]\n"
        ))
        .unwrap();
        let on = |address: &str| config.accounting_on(address.parse().unwrap()).is_some();
        assert!(on("127.0.0.1:1813") && !on("127.0.0.1:1812"));
        assert_eq!(config.listen().len(), 2);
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
            "secret = \"x\"\n[[users]]\nname = \"u\"\npassword = \"hunter2",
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
        let database = |table: &str| {
            load(&format!(
                "{SERVER}[database]\nkey_file = \"database-key\"\n{table}\n"
            ))
        };
        let e = error(&format!("{SERVER}[database]\nurl = \"{safe}\"\n"));
        assert!(e.contains("missing field `key_file`"), "{e}");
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
