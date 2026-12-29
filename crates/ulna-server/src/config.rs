//! Configuration file loading and validation.
//!
//! A [`Config`] is always fully valid. Error messages never quote the file,
//! because the offending line may hold a shared secret.

use std::{
    collections::HashSet,
    fmt, fs, io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use serde::{Deserialize, Deserializer, de::Error as _};
use ulna_auth::{Credential, StaticStore};
use ulna_eap::{TlsConfig, TlsFiles};
use ulna_proto::MAX_VALUE_LEN;
use zeroize::Zeroizing;

/// RFC 2865 section 3: secrets SHOULD be at least 16 octets.
const RECOMMENDED_SECRET_LEN: usize = 16;
/// Metric label for packets from unregistered addresses.
const RESERVED_CLIENT_NAME: &str = "unknown";

#[derive(Debug)]
pub struct Config {
    pub server: Server,
    pub telemetry: Telemetry,
    pub users: StaticStore,
    /// `None` rejects every EAP request.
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
    checks_revocation: bool,
}

#[cfg(test)]
impl Eap {
    pub(crate) fn for_test(session: ulna_eap::Config) -> Self {
        Self {
            session,
            checks_revocation: false,
        }
    }
}

#[derive(Debug)]
pub struct Client {
    pub name: String,
    pub network: IpNet,
    pub secret: SecretSlice<u8>,
    pub require_message_authenticator: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: Server,
    #[serde(default)]
    telemetry: Telemetry,
    eap: Option<RawEap>,
    #[serde(default)]
    clients: Vec<RawClient>,
    #[serde(default)]
    users: Vec<RawUser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    name: String,
    address: String,
    secret: Option<RawSecret>,
    secret_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    require_message_authenticator: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEap {
    #[serde(default = "default_fragment_size")]
    fragment_size: usize,
    tls: RawTls,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    certificate_file: PathBuf,
    private_key_file: PathBuf,
    client_ca_file: PathBuf,
    #[serde(default)]
    crl_files: Vec<PathBuf>,
    ocsp_response_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUser {
    name: String,
    password: Option<RawSecret>,
    password_hash: Option<RawSecret>,
}

struct RawSecret(SecretString);

impl<'de> Deserialize<'de> for RawSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // The default error quotes the value.
        String::deserialize(d)
            .map(|s| Self(s.into()))
            .map_err(|_| D::Error::custom("expected a string"))
    }
}

fn default_max_inflight() -> NonZeroUsize {
    const { NonZeroUsize::new(4096).unwrap() }
}

fn default_fragment_size() -> usize {
    1024
}

fn default_true() -> bool {
    true
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("{}:{line}: {message}", path.display())]
    Syntax {
        path: PathBuf,
        line: usize,
        message: String,
    },
    #[error("{}: {problems}", path.display())]
    Invalid { path: PathBuf, problems: Problems },
}

/// Everything wrong with a file, so it can be fixed in one go.
#[derive(Debug)]
pub struct Problems(Vec<String>);

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

impl Config {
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
        Self::validate(raw, path.parent().unwrap_or(Path::new("."))).map_err(|problems| {
            ConfigError::Invalid {
                path: path.into(),
                problems: Problems(problems),
            }
        })
    }

    fn validate(raw: RawConfig, base: &Path) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();

        if raw.server.listen.is_empty() {
            problems.push("server.listen is empty".into());
        }
        let mut addresses = HashSet::new();
        for address in &raw.server.listen {
            if !addresses.insert(address) {
                problems.push(format!("server.listen has {address} twice"));
            }
        }
        if let Err(e) = ulna_telemetry::validate_log_filter(&raw.telemetry.log_filter) {
            problems.push(format!("telemetry.log_filter: {e}"));
        }

        let mut clients = Vec::new();
        let mut names = HashSet::new();
        let mut networks = HashSet::new();
        for client in raw.clients {
            let name = client.name.clone();
            match client.validate(base) {
                Ok(client) => {
                    if !networks.insert(client.network) {
                        problems.push(format!(
                            "client {name:?}: {} is already used by another client",
                            client.network
                        ));
                    }
                    clients.push(Arc::new(client));
                }
                Err(e) => problems.push(format!("client {name:?}: {e}")),
            }
            if !names.insert(name.clone()) {
                problems.push(format!("client {name:?} is defined twice"));
            }
        }
        clients.sort_by_key(|c| std::cmp::Reverse(c.network.prefix_len()));

        let mut users = StaticStore::default();
        for user in raw.users {
            let name = user.name.clone();
            match user.validate() {
                Ok(credential) => {
                    if !users.insert(name.as_bytes(), credential) {
                        problems.push(format!("user {name:?} is defined twice"));
                    }
                }
                Err(e) => problems.push(format!("user {name:?}: {e}")),
            }
        }

        let mut eap = None;
        if let Some(raw) = raw.eap {
            match raw.validate(base) {
                Ok(valid) => eap = Some(valid),
                Err(e) => problems.push(format!("eap: {e}")),
            }
        }

        if problems.is_empty() {
            Ok(Self {
                server: raw.server,
                telemetry: raw.telemetry,
                users,
                eap,
                clients,
            })
        } else {
            Err(problems)
        }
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
        if self.eap.as_ref().is_some_and(|e| !e.checks_revocation) {
            warnings.push("eap.tls.crl_files is empty: revoked certificates are accepted".into());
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

impl RawClient {
    fn validate(self, base: &Path) -> Result<Client, String> {
        if self.name.is_empty() || self.name == RESERVED_CLIENT_NAME {
            return Err(format!(
                "name must not be empty or {RESERVED_CLIENT_NAME:?}"
            ));
        }
        let network = parse_network(&self.address)?;
        let secret: SecretSlice<u8> = match (self.secret, self.secret_file) {
            (Some(s), None) => s.0.expose_secret().as_bytes().to_vec().into(),
            (None, Some(file)) => read_secret(&base.join(file))?,
            _ => return Err("set exactly one of secret and secret_file".into()),
        };
        // RFC 2865 section 3: the secret MUST NOT be empty.
        if secret.expose_secret().is_empty() {
            return Err("the secret is empty".into());
        }
        Ok(Client {
            name: self.name,
            network,
            secret,
            require_message_authenticator: self.require_message_authenticator,
        })
    }
}

impl RawEap {
    fn validate(self, base: &Path) -> Result<Eap, String> {
        // The upper limit leaves room for the other attributes of a reply.
        if !(128..=3500).contains(&self.fragment_size) {
            return Err("fragment_size must be between 128 and 3500".into());
        }
        let read = |name: &str, file: &Path| {
            let path = base.join(file);
            fs::read(&path)
                .map(Zeroizing::new)
                .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))
        };
        let certificate = read("tls.certificate_file", &self.tls.certificate_file)?;
        let private_key = read("tls.private_key_file", &self.tls.private_key_file)?;
        let client_ca = read("tls.client_ca_file", &self.tls.client_ca_file)?;
        let crls = (self.tls.crl_files.iter())
            .map(|file| read("tls.crl_files", file))
            .collect::<Result<Vec<_>, _>>()?;
        let ocsp_response = (self.tls.ocsp_response_file.iter())
            .map(|file| read("tls.ocsp_response_file", file).map(|bytes| bytes.to_vec()))
            .next()
            .transpose()?;
        let tls = TlsConfig::new(TlsFiles {
            certificate: &certificate,
            private_key: &private_key,
            client_ca: &client_ca,
            crls: crls.iter().map(|c| c.as_slice()).collect(),
            ocsp_response,
        })
        .map_err(|e| format!("tls: {e}"))?;
        Ok(Eap {
            session: ulna_eap::Config {
                tls,
                fragment_size: self.fragment_size,
            },
            checks_revocation: !crls.is_empty(),
        })
    }
}

impl RawUser {
    fn validate(self) -> Result<Credential, String> {
        if self.name.is_empty() || self.name.len() > MAX_VALUE_LEN {
            return Err(format!("name must be 1 to {MAX_VALUE_LEN} octets"));
        }
        match (self.password, self.password_hash) {
            (Some(p), None) => Credential::cleartext(p.0.expose_secret().as_bytes()),
            (None, Some(h)) => Credential::password_hash(h.0.expose_secret()),
            _ => return Err("set exactly one of password and password_hash".into()),
        }
        .map_err(|e| e.to_string())
    }
}

fn parse_network(text: &str) -> Result<IpNet, String> {
    let network = text
        .parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("address {text:?} is not an IP address or network"))?;
    if network != network.trunc() {
        return Err(format!(
            "address {text} has host bits set; did you mean {}?",
            network.trunc()
        ));
    }
    Ok(network)
}

/// Reads a secret, dropping the one line ending that editors add.
fn read_secret(path: &Path) -> Result<SecretSlice<u8>, String> {
    let bytes = fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read secret_file {}: {e}", path.display()))?;
    let secret = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let secret = secret.strip_suffix(b"\r").unwrap_or(secret);
    Ok(secret.to_vec().into())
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
}
