//! Certificates of both sides.

use std::sync::Arc;

use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{
        CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime, pem::PemObject,
    },
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
    version::{TLS12, TLS13},
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// draft-ietf-radext-radiusdtls-bis section 3.6.
const ALPN: &[u8] = b"radius/1.0";

/// The contents of PEM files.
pub struct Files<'a> {
    /// The server certificate, then its intermediates.
    pub certificate: &'a [u8],
    pub private_key: &'a [u8],
    pub client_ca: &'a [u8],
    pub crls: &'a [&'a [u8]],
}

#[derive(Debug)]
pub struct Tls {
    server: Arc<ServerConfig>,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl Tls {
    /// Errors never quote a file.
    pub fn new(files: &Files<'_>) -> Result<Self, String> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        for certificate in certificates(files.client_ca, "client_ca_file")? {
            (roots.add(certificate)).map_err(|e| format!("client_ca_file: {e}"))?;
        }
        let mut crls = Vec::new();
        for file in files.crls {
            let found = CertificateRevocationListDer::pem_slice_iter(file);
            crls.extend(pem(found, "crl_files")?);
        }
        // With CRLs, the whole chain is checked and an unknown status is
        // refused. Neither applies without any.
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .with_crls(crls)
                .enforce_revocation_expiration()
                .build()
                .map_err(|e| format!("client_ca_file: {e}"))?;
        let chain = certificates(files.certificate, "certificate_file")?;
        let key = PrivateKeyDer::from_pem_slice(files.private_key)
            .map_err(|_| "private_key_file holds no valid PEM data")?;
        let unusable = |e| format!("the certificate and private key are not usable: {e}");
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13, &TLS12])
            .map_err(unusable)?
            .with_client_cert_verifier(Arc::clone(&verifier))
            .with_single_cert(chain, key)
            .map_err(unusable)?;
        server.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Self {
            server: Arc::new(server),
            verifier,
        })
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        Arc::clone(&self.server).into()
    }

    /// Whether a certificate that was good once still is.
    pub fn verify(&self, chain: &[CertificateDer<'_>]) -> Result<(), rustls::Error> {
        let (certificate, intermediates) =
            (chain.split_first()).ok_or(rustls::Error::NoCertificatesPresented)?;
        self.verifier
            .verify_client_cert(certificate, intermediates, UnixTime::now())
            .map(|_| ())
    }
}

/// The DNS names a certificate is for, in lower case. Those with `*` would let
/// a client be several at once, so they do not count.
pub fn dns_names(certificate: &CertificateDer<'_>) -> Vec<String> {
    let Ok((_, certificate)) = X509Certificate::from_der(certificate) else {
        return Vec::new();
    };
    let Ok(Some(names)) = certificate.subject_alternative_name() else {
        return Vec::new();
    };
    (names.value.general_names.iter())
        .filter_map(|name| match name {
            GeneralName::DNSName(name) if !name.contains('*') => Some(name.to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn certificates(data: &[u8], name: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    pem(CertificateDer::pem_slice_iter(data), name)
}

fn pem<T, E>(found: impl Iterator<Item = Result<T, E>>, name: &str) -> Result<Vec<T>, String> {
    let found: Vec<_> = found.collect::<Result<_, _>>().unwrap_or_default();
    if found.is_empty() {
        return Err(format!("{name} holds no valid PEM data"));
    }
    Ok(found)
}
