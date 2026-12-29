//! What is measured.

use std::{fs, path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::TLS13,
};

use crate::{
    Result,
    peer::{Md5Peer, Peer, TlsPeer, Tunnel},
};

/// Of every user.
const PASSWORD: &str = "wonderland";

pub struct Scenario {
    pub name: &'static str,
    /// How the database has the password. The users are `KIND-0`, `KIND-1` ...
    pub stored: &'static str,
    kind: &'static str,
    /// Which server to ask.
    pub method: &'static str,
    login: Login,
}

enum Login {
    Md5,
    Tls(Arc<ClientConfig>),
    Tunnel(Tunnel, Arc<ClientConfig>),
}

impl Scenario {
    pub fn all(certificates: &Path) -> Result<Vec<Self>> {
        let without = Arc::new(tls(certificates, false)?);
        let with = Arc::new(tls(certificates, true)?);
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
                "EAP-TTLS/PAP",
                "NT hash",
                "nt",
                "ttls",
                tunnel(Tunnel::TtlsPap),
            ),
            (
                "EAP-TTLS/PAP",
                "Argon2",
                "argon2",
                "ttls",
                tunnel(Tunnel::TtlsPap),
            ),
        ]
        .into_iter()
        .map(|(name, stored, kind, method, login)| Self {
            name,
            stored,
            kind,
            method,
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

/// Without resumption, as every login is that of another device.
fn tls(certificates: &Path, authenticate: bool) -> Result<ClientConfig> {
    let read = |name| fs::read(certificates.join(name));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&read("ca.pem")?)?)?;
    let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots);
    let mut config = if authenticate {
        let certificate = CertificateDer::from_pem_slice(&read("client.pem")?)?;
        let key = PrivateKeyDer::from_pem_slice(&read("client.key")?)?;
        builder.with_client_auth_cert(vec![certificate], key)?
    } else {
        builder.with_no_client_auth()
    };
    config.resumption = Resumption::disabled();
    Ok(config)
}
