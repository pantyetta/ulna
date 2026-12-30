//! From the file to a usable configuration, reading the files it names.

mod radsec;

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretSlice};
use ulna_auth::{Credential, Device, Devices, MacAddress, StaticStore, User, VlanId};
use ulna_database::{Database, Keys, Options, UrlError};
use ulna_eap::{ClientFiles, MethodConfig, ServerFiles};
use ulna_proto::MAX_VALUE_LEN;
use zeroize::Zeroizing;

use super::{
    Accounting, Config, Eap,
    file::{
        RawAccounting, RawClient, RawConfig, RawDatabase, RawDevice, RawEap, RawMethod, RawTls,
        RawUser,
    },
};
use crate::{
    clients::{Client, ClientTable, parse_network},
    directory::Directory,
    expiry::Expiry,
};

/// Checks everything, and reports every problem at once.
pub(super) fn validate(raw: RawConfig, base: &Path) -> Result<Config, Vec<String>> {
    let mut problems = Vec::new();

    // RadSec takes everything on one port.
    if raw.server.listen.is_empty() && raw.radsec.is_none() {
        problems.push("server.listen is empty".into());
    }
    let mut addresses = HashSet::new();
    let accounting = raw.accounting.iter().flat_map(|a| &a.listen);
    for address in raw.server.listen.iter().chain(accounting) {
        if !addresses.insert(address) {
            problems.push(format!("two listen settings have {address}"));
        }
    }
    if let Some(accounting) = &raw.accounting {
        if accounting.listen.is_empty() && raw.radsec.is_none() {
            problems.push("accounting.listen is empty".into());
        }
        if raw.database.is_none() {
            problems.push("accounting needs [database]".into());
        }
        if !(1..=36_500).contains(&accounting.keep_days) {
            problems.push("accounting.keep_days must be 1 to 36500".into());
        }
        // RFC 2869 section 5.16.
        if accounting.interim_interval.is_some_and(|i| i < 60) {
            problems.push("accounting.interim_interval must be at least 60".into());
        }
    }
    if let Err(e) = ulna_telemetry::validate_log_filter(&raw.telemetry.log_filter) {
        problems.push(format!("telemetry.log_filter: {e}"));
    }

    let mut clients = ClientTable::default();
    let mut names = HashSet::new();
    for client in raw.clients {
        let name = client.name.clone();
        match client.validate(base) {
            Ok((network, client)) => {
                if !clients.insert(network, client) {
                    problems.push(format!(
                        "client {name:?}: {network} is already used by another client"
                    ));
                }
            }
            Err(e) => problems.push(format!("client {name:?}: {e}")),
        }
        if !names.insert(name.clone()) {
            problems.push(format!("client {name:?} is defined twice"));
        }
    }

    let mut radsec = None;
    if raw.radsec.as_ref().is_some_and(|r| r.clients_in_database) && raw.database.is_none() {
        problems.push("radsec.clients_in_database needs [database]".into());
    }
    if let Some(raw) = raw.radsec {
        match raw.validate(base, &mut clients) {
            Ok(valid) => radsec = Some(valid),
            Err(found) => problems.extend(found.into_iter().map(|e| format!("radsec: {e}"))),
        }
    }

    let mut users = StaticStore::default();
    for user in raw.users {
        let name = user.name.clone();
        match user.validate() {
            Ok(user) => {
                if !users.insert(name.as_bytes(), user) {
                    problems.push(format!("user {name:?} is defined twice"));
                }
            }
            Err(e) => problems.push(format!("user {name:?}: {e}")),
        }
    }

    let mut devices = Devices::default();
    for device in raw.devices {
        let name = device.mac.clone();
        match device.validate() {
            Ok((mac, device)) => {
                if !devices.insert(mac, device) {
                    problems.push(format!("device {name:?} is defined twice"));
                }
            }
            Err(e) => problems.push(format!("device {name:?}: {e}")),
        }
    }

    let mut database = None;
    let mut client_keys = None;
    let mut accounting = None;
    if let Some(settings) = raw.database {
        match settings.validate(base, raw.accounting) {
            Ok((valid, keys, valid_accounting)) => {
                database = Some(valid);
                client_keys = keys;
                accounting = valid_accounting;
            }
            Err(e) => problems.push(format!("database: {e}")),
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
        Ok(Config {
            server: raw.server,
            telemetry: raw.telemetry,
            health: raw.health,
            directory: Directory {
                users,
                devices,
                database,
            },
            accounting,
            radsec,
            eap,
            clients,
            client_keys,
        })
    } else {
        Err(problems)
    }
}

impl RawClient {
    fn validate(self, base: &Path) -> Result<(IpNet, Client), String> {
        let network = parse_network(&self.address)?;
        let secret: SecretSlice<u8> = match (self.secret, self.secret_file) {
            (Some(s), None) => s.0.expose_secret().as_bytes().to_vec().into(),
            (None, Some(file)) => read_secret("secret_file", &base.join(file))?,
            _ => return Err("set exactly one of secret and secret_file".into()),
        };
        let client = Client {
            name: self.name,
            secret,
            require_message_authenticator: self.require_message_authenticator,
            mac_authentication: self.mac_authentication,
            status_server: self.status_server,
        };
        Ok((network, client.validate()?))
    }
}

type Databases = (Database, Option<Arc<Keys>>, Option<Accounting>);

impl RawDatabase {
    fn validate(self, base: &Path, accounting: Option<RawAccounting>) -> Result<Databases, String> {
        let url = match (self.url, self.url_file) {
            (Some(url), None) => url.0,
            (None, Some(file)) => {
                let url = read_secret("url_file", &base.join(file))?;
                let url = std::str::from_utf8(url.expose_secret());
                url.map_err(|_| UrlError::Invalid.to_string())?.into()
            }
            _ => return Err("set exactly one of url and url_file".into()),
        };
        let keys = (self.clients_key_file.iter())
            .map(|file| {
                let text = read_secret("clients_key_file", &base.join(file))?;
                let keys = Keys::parse(text.expose_secret());
                keys.map_err(|e| format!("clients_key_file: {e}"))
            })
            .next()
            .transpose()?;
        let connect = |max_connections| {
            Database::new(&Options {
                url: url.clone(),
                max_connections,
                timeout: Duration::from_millis(self.timeout_ms.get()),
            })
            .map_err(|e| e.to_string())
        };
        let accounting = accounting
            .map(|raw| {
                connect(raw.max_connections).map(|database| Accounting {
                    listen: raw.listen,
                    keep_days: raw.keep_days,
                    interim_interval: raw.interim_interval,
                    max_inflight: raw.max_inflight,
                    database,
                })
            })
            .transpose()?;
        let database = connect(self.max_connections)?;
        Ok((database, keys.map(Arc::new), accounting))
    }
}

impl RawEap {
    fn validate(self, base: &Path) -> Result<Eap, String> {
        // The upper limit leaves room for the other attributes of a reply.
        if !(128..=3500).contains(&self.fragment_size) {
            return Err("fragment_size must be between 128 and 3500".into());
        }
        if self.methods.is_empty() {
            return Err("methods is empty".into());
        }
        if (self.methods.iter().enumerate())
            .any(|(i, m)| self.methods.iter().skip(i + 1).any(|n| n == m))
        {
            return Err("methods has the same method twice".into());
        }
        if self.tls.is_some() != self.methods.contains(&RawMethod::Tls) {
            return Err("[eap.tls] is needed if, and only if, methods has \"tls\"".into());
        }
        if self.peap.is_some() && !self.methods.contains(&RawMethod::Peap) {
            return Err("[eap.peap] is of no use unless methods has \"peap\"".into());
        }
        let needs_certificate = self.methods.iter().any(|m| *m != RawMethod::Md5);
        let read_pem = |name: &str, file: &Option<PathBuf>| match file {
            Some(file) => read_pem_file(base, name, file),
            None if needs_certificate => Err(format!("{name} is missing")),
            None => Ok(Zeroizing::default()),
        };
        let certificate = read_pem("certificate_file", &self.certificate_file)?;
        let private_key = read_pem("private_key_file", &self.private_key_file)?;
        let ocsp_response = (self.ocsp_response_file.iter())
            .map(|file| read_pem_file(base, "ocsp_response_file", file))
            .next()
            .transpose()?;
        let server = ServerFiles {
            certificate: &certificate,
            private_key: &private_key,
            ocsp_response: ocsp_response.as_ref().map(|r| r.as_slice()),
        };
        let mut methods = Vec::new();
        let mut crls = Vec::new();
        for method in &self.methods {
            match method {
                // Present, as checked above.
                RawMethod::Tls => {
                    if let Some(tls) = &self.tls {
                        let (method, files) = tls.validate(base, &server)?;
                        methods.push(method);
                        crls = files;
                    }
                }
                RawMethod::Md5 => methods.push(MethodConfig::md5()),
                RawMethod::Ttls => {
                    methods.push(MethodConfig::ttls(&server).map_err(|e| e.to_string())?);
                }
                RawMethod::Peap => {
                    let required = (self.peap.as_ref()).is_some_and(|p| p.require_crypto_binding);
                    let peap = MethodConfig::peap(&server, required);
                    methods.push(peap.map_err(|e| e.to_string())?);
                }
            }
        }
        Ok(Eap {
            session: ulna_eap::Config {
                methods,
                fragment_size: self.fragment_size,
            },
            expiry: Expiry::new(&certificate, crls.iter().map(|c| c.as_slice())),
            offers_md5: self.methods.contains(&RawMethod::Md5),
            accepts_revoked: self.tls.is_some_and(|t| t.crl_files.is_empty()),
        })
    }
}

/// The contents of several.
type Files = Vec<Zeroizing<Vec<u8>>>;

impl RawTls {
    /// Also returns the CRLs.
    fn validate(
        &self,
        base: &Path,
        server: &ServerFiles<'_>,
    ) -> Result<(MethodConfig, Files), String> {
        let ca = read_pem_file(base, "tls.client_ca_file", &self.client_ca_file)?;
        let crls = (self.crl_files.iter())
            .map(|file| read_pem_file(base, "tls.crl_files", file))
            .collect::<Result<Vec<_>, _>>()?;
        let contents: Vec<_> = crls.iter().map(|c| c.as_slice()).collect();
        let client = ClientFiles {
            ca: &ca,
            crls: &contents,
        };
        let method = MethodConfig::tls(server, &client).map_err(|e| e.to_string())?;
        Ok((method, crls))
    }
}

impl RawUser {
    fn validate(self) -> Result<User, String> {
        if self.name.is_empty() || self.name.len() > MAX_VALUE_LEN {
            return Err(format!("name must be 1 to {MAX_VALUE_LEN} octets"));
        }
        let vlan = parse_vlan(self.vlan)?;
        let credential = match (self.password, self.password_hash, self.nt_hash) {
            (Some(p), None, None) => Credential::cleartext(p.0.expose_secret().as_bytes()),
            (None, Some(h), None) => Credential::password_hash(h.0.expose_secret()),
            (None, None, Some(h)) => Credential::nt_hash(h.0.expose_secret()),
            _ => return Err("set exactly one of password, password_hash and nt_hash".into()),
        }
        .map_err(|e| e.to_string())?;
        Ok(User { credential, vlan })
    }
}

impl RawDevice {
    fn validate(self) -> Result<(MacAddress, Device), String> {
        let mac = MacAddress::parse(self.mac.as_bytes()).ok_or("not a MAC address")?;
        let vlan = parse_vlan(self.vlan)?;
        Ok((mac, Device { vlan }))
    }
}

fn parse_vlan(number: Option<i64>) -> Result<Option<VlanId>, String> {
    number
        .map(|n| VlanId::new(n).ok_or_else(|| "vlan must be 1 to 4094".into()))
        .transpose()
}

/// May hold a private key.
fn read_pem_file(base: &Path, name: &str, file: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = base.join(file);
    fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))
}

/// Reads a secret, dropping the one line ending that editors add.
fn read_secret(name: &str, path: &Path) -> Result<SecretSlice<u8>, String> {
    let bytes = fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))?;
    let secret = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let secret = secret.strip_suffix(b"\r").unwrap_or(secret);
    Ok(secret.to_vec().into())
}
