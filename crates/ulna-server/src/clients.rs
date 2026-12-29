//! Who may ask this server: each NAS or proxy, by its address.

mod stored;
mod table;

use std::net::IpAddr;

use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretSlice};

pub use self::{
    stored::StoredClients,
    table::{ClientTable, Unmatched, find, find_by_certificate},
};

/// Metric label for packets from unregistered addresses.
const RESERVED_NAME: &str = "unknown";
/// RFC 2865 section 3: secrets SHOULD be at least 16 octets.
pub const RECOMMENDED_SECRET_LEN: usize = 16;

#[derive(Debug)]
pub struct Client {
    pub name: String,
    pub secret: SecretSlice<u8>,
    pub require_message_authenticator: bool,
    /// Whether a User-Name that is a MAC address means a device.
    pub mac_authentication: bool,
    /// Whether to answer its Status-Server.
    pub status_server: bool,
}

impl Client {
    pub fn validate(self) -> Result<Self, String> {
        if self.name.is_empty() || self.name == RESERVED_NAME {
            return Err(format!("name must not be empty or {RESERVED_NAME:?}"));
        }
        // RFC 2865 section 3: the secret MUST NOT be empty.
        if self.secret.expose_secret().is_empty() {
            return Err("the secret is empty".into());
        }
        Ok(self)
    }

    pub fn has_short_secret(&self) -> bool {
        self.secret.expose_secret().len() < RECOMMENDED_SECRET_LEN
    }
}

/// The shared secret inside TLS (RFC 6614 section 2.3). Protects nothing.
const RADSEC_SECRET: &[u8] = b"radsec";

/// A client that proves who it is with a certificate (design 0018).
#[derive(Debug, Clone)]
pub struct RadSecClient {
    /// A DNS name in lower case, or one with `*` as the first label.
    pub certificate_name: String,
    /// Where it may connect from, if that matters.
    pub network: Option<IpNet>,
    pub client: std::sync::Arc<Client>,
}

impl RadSecClient {
    pub fn new(
        name: String,
        certificate_name: &str,
        network: Option<IpNet>,
        mac_authentication: bool,
        status_server: bool,
    ) -> Result<Self, String> {
        let certificate_name = certificate_name.to_ascii_lowercase();
        let host = (certificate_name.strip_prefix("*.")).unwrap_or(&certificate_name);
        let is_label = |label: &str| {
            !label.is_empty()
                && (label.bytes()).all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        };
        if !host.split('.').all(is_label) {
            return Err(format!(
                "certificate_name {certificate_name:?} is not a DNS name, nor `*.` and one"
            ));
        }
        let client = Client {
            name,
            secret: RADSEC_SECRET.to_vec().into(),
            // TLS protects every packet.
            require_message_authenticator: false,
            mac_authentication,
            status_server,
        };
        Ok(Self {
            certificate_name,
            network,
            client: std::sync::Arc::new(client.validate()?),
        })
    }
}

/// Reads an address or a network.
pub fn parse_network(text: &str) -> Result<IpNet, String> {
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
