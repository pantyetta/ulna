//! Certificates and TLS parameters.

use std::sync::Arc;

use rustls::{
    RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, pem::PemObject},
    server::{
        NoClientAuth, NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier,
    },
    version::{TLS12, TLS13},
};

/// What the server presents. PEM but for the OCSP response.
#[derive(Clone, Copy, Default)]
pub struct ServerFiles<'a> {
    /// The server certificate, then its intermediates.
    pub certificate: &'a [u8],
    pub private_key: &'a [u8],
    pub ocsp_response: Option<&'a [u8]>,
}

/// How to judge the certificates of peers. PEM.
#[derive(Clone, Copy, Default)]
pub struct ClientFiles<'a> {
    pub ca: &'a [u8],
    pub crls: &'a [&'a [u8]],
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
pub(crate) struct TlsConfig(pub Arc<ServerConfig>);

impl TlsConfig {
    /// Peers prove who they are some other way.
    pub fn without_client_certificates(server: &ServerFiles<'_>) -> Result<Self, TlsConfigError> {
        Self::new(server, Arc::new(NoClientAuth))
    }

    pub fn with_client_certificates(
        server: &ServerFiles<'_>,
        client: &ClientFiles<'_>,
    ) -> Result<Self, TlsConfigError> {
        let mut roots = RootCertStore::empty();
        for certificate in certificates(client.ca, "client_ca_file")? {
            roots
                .add(certificate)
                .map_err(|e| TlsConfigError::ClientCa(e.to_string()))?;
        }
        let mut crls = Vec::new();
        for file in client.crls {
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
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .with_crls(crls)
            .enforce_revocation_expiration()
            .build()
            .map_err(|e| TlsConfigError::ClientCa(e.to_string()))?;
        Self::new(server, verifier)
    }

    fn new(
        server: &ServerFiles<'_>,
        verifier: Arc<dyn ClientCertVerifier>,
    ) -> Result<Self, TlsConfigError> {
        let chain = certificates(server.certificate, "certificate_file")?;
        let key = PrivateKeyDer::from_pem_slice(server.private_key)
            .map_err(|_| TlsConfigError::Pem("private_key_file"))?;
        let ocsp_response = server.ocsp_response.unwrap_or_default().to_vec();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(TlsConfigError::Certificate)?
            .with_client_cert_verifier(verifier)
            .with_single_cert_with_ocsp(chain, key, ocsp_response)
            .map_err(TlsConfigError::Certificate)?;
        // No resumption: every authentication is a full one. RFC 9427 section
        // 3 forbids tickets that would skip the authentication in a tunnel.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self(Arc::new(config)))
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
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
