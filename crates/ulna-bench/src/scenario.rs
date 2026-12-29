//! What is measured.

use std::{path::Path, sync::Arc};

use rustls::{ClientConfig, SupportedProtocolVersion};

use crate::{
    Result,
    peer::{Md5Peer, Peer, TlsPeer, Tunnel},
    tls::client_config,
};

/// Of every user.
const PASSWORD: &str = "wonderland";

pub struct Scenario {
    pub name: &'static str,
    /// How the database has the password. The users are `KIND-0`, `KIND-1` ...
    pub stored: &'static str,
    kind: &'static str,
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
            ("EAP-MD5", "cleartext", "clear", "md5", Login::Md5),
            (
                "PEAP/MS-CHAP-V2",
                "NT hash",
                "nt",
                "peap",
                tunnel(Tunnel::Peap),
            ),
            ("EAP-TLS", "not used", "device", "tls", Login::Tls(with)),
            (
                "EAP-TTLS/MS-CHAP-V2",
                "NT hash",
                "nt",
                "ttls-mschapv2",
                tunnel(Tunnel::TtlsMsChapV2),
            ),
            (
                "EAP-TTLS/PAP",
                "Argon2",
                "argon2",
                "ttls-pap",
                tunnel(Tunnel::TtlsPap),
            ),
        ]
        .into_iter()
        .map(|(name, stored, kind, server, login)| Self {
            name,
            stored,
            kind,
            server,
            login,
        })
        .collect())
    }

    /// Someone who is about to log in.
    pub fn peer(&self, user: u32) -> Result<Box<dyn Peer>> {
        let user = format!("{}-{user}", self.kind);
        Ok(match &self.login {
            Login::Md5 => Box::new(Md5Peer::new(user, PASSWORD)),
            Login::Tls(config) => Box::new(TlsPeer::with_certificate(user, config)?),
            Login::Tunnel(tunnel, config) => {
                Box::new(TlsPeer::with_tunnel(*tunnel, user, PASSWORD, config)?)
            }
        })
    }
}
