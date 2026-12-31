//! What is measured.

use std::{path::Path, sync::Arc};

use rustls::{ClientConfig, SupportedProtocolVersion};

use crate::{
    Result,
    peer::{Md5Peer, Peer, TlsPeer, Tunnel},
    tls::client_config,
};

/// Of every user.
pub const PASSWORD: &str = "wonderland";

pub fn user_name(number: u32) -> String {
    format!("user-{number}")
}

pub struct Scenario {
    pub name: &'static str,
    /// Which server to ask.
    pub server: &'static str,
    login: Login,
}

enum Login {
    Md5,
    Tls(Arc<ClientConfig>),
    Tunnel(Tunnel, Arc<ClientConfig>),
}

impl Scenario {
    pub fn all(
        certificates: &Path,
        version: &'static SupportedProtocolVersion,
    ) -> Result<Vec<Self>> {
        let without = Arc::new(client_config(certificates, false, version)?);
        let with = Arc::new(client_config(certificates, true, version)?);
        let tunnel = |tunnel| Login::Tunnel(tunnel, Arc::clone(&without));
        Ok([
            ("EAP-MD5", "md5", Login::Md5),
            ("PEAP/MS-CHAP-V2", "peap", tunnel(Tunnel::Peap)),
            ("EAP-TLS", "tls", Login::Tls(with)),
            (
                "EAP-TTLS/MS-CHAP-V2",
                "ttls-mschapv2",
                tunnel(Tunnel::TtlsMsChapV2),
            ),
            ("EAP-TTLS/PAP", "ttls-pap", tunnel(Tunnel::TtlsPap)),
        ]
        .into_iter()
        .map(|(name, server, login)| Self {
            name,
            server,
            login,
        })
        .collect())
    }

    /// Someone who is about to log in.
    pub fn peer(&self, user: u32) -> Result<Box<dyn Peer>> {
        let user = user_name(user);
        Ok(match &self.login {
            Login::Md5 => Box::new(Md5Peer::new(user, PASSWORD)),
            Login::Tls(config) => Box::new(TlsPeer::with_certificate(user, config)?),
            Login::Tunnel(tunnel, config) => {
                Box::new(TlsPeer::with_tunnel(*tunnel, user, PASSWORD, config)?)
            }
        })
    }
}
