//! How devices and switches speak TLS.

use std::{fs, path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, SupportedProtocolVersion,
    client::Resumption,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

use crate::Result;

/// In the certificate of the server.
pub const SERVER_NAME: &str = "radius.example.com";

/// Without resumption, as every login is that of another device.
pub fn client_config(
    certificates: &Path,
    authenticate: bool,
    version: &'static SupportedProtocolVersion,
) -> Result<ClientConfig> {
    let read = |name| fs::read(certificates.join(name));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&read("ca.pem")?)?)?;
    let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[version])?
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
