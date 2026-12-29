//! Certificates and TLS parameters.

use std::sync::Arc;

use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, pem::PemObject},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
    version::{TLS12, TLS13},
};

/// The contents of the configured files. All are PEM but the OCSP response.
#[derive(Default)]
pub struct TlsFiles<'a> {
    /// The server certificate, then its intermediates.
    pub certificate: &'a [u8],
    pub private_key: &'a [u8],
    pub client_ca: &'a [u8],
    pub crls: Vec<&'a [u8]>,
    pub ocsp_response: Option<Vec<u8>>,
}

/// Never quotes a file.
#[derive(Debug, thiserror::Error)]
pub enum TlsConfigError {
    #[error("{0} holds no valid PEM data")]
    Pem(&'static str),
    #[error("the client CA certificate is not usable: {0}")]
    ClientCa(String),
    #[error("the server certificate and private key are not usable: {0}")]
    Certificate(rustls::Error),
}

/// Ready to accept TLS connections. Cheap to clone.
#[derive(Debug, Clone)]
pub struct TlsConfig(pub(crate) Arc<ServerConfig>);

impl TlsConfig {
    pub fn new(files: TlsFiles<'_>) -> Result<Self, TlsConfigError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        for certificate in certificates(files.client_ca, "client_ca_file")? {
            roots
                .add(certificate)
                .map_err(|e| TlsConfigError::ClientCa(e.to_string()))?;
        }
        let mut crls = Vec::new();
        for file in files.crls {
            let found: Vec<_> = CertificateRevocationListDer::pem_slice_iter(file)
                .collect::<Result<_, _>>()
                .map_err(|_| TlsConfigError::Pem("crl_files"))?;
            if found.is_empty() {
                return Err(TlsConfigError::Pem("crl_files"));
            }
            crls.extend(found);
        }
        // With CRLs, the whole chain is checked and an unknown status is
        // refused. Neither applies without any.
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .with_crls(crls)
                .enforce_revocation_expiration()
                .build()
                .map_err(|e| TlsConfigError::ClientCa(e.to_string()))?;

        let chain = certificates(files.certificate, "certificate_file")?;
        let key = PrivateKeyDer::from_pem_slice(files.private_key)
            .map_err(|_| TlsConfigError::Pem("private_key_file"))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(TlsConfigError::Certificate)?
            .with_client_cert_verifier(verifier)
            .with_single_cert_with_ocsp(chain, key, files.ocsp_response.unwrap_or_default())
            .map_err(TlsConfigError::Certificate)?;
        // No resumption: every authentication checks the certificate.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self(Arc::new(config)))
    }
}

fn certificates(
    pem: &[u8],
    name: &'static str,
) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    let found: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|_| TlsConfigError::Pem(name))?;
    if found.is_empty() {
        return Err(TlsConfigError::Pem(name));
    }
    Ok(found)
}
