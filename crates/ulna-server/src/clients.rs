//! Who may ask this server: each NAS or proxy, by its address.

mod secret;
mod stored;
mod table;

use std::net::IpAddr;

use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretSlice};

pub use self::{
    secret::Keys,
    stored::StoredClients,
    table::{ClientTable, find},
};

/// Metric label for packets from unregistered addresses.
const RESERVED_NAME: &str = "unknown";
/// RFC 2865 section 3: secrets SHOULD be at least 16 octets.
pub const RECOMMENDED_SECRET_LEN: usize = 16;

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
