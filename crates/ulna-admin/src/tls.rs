//! Accepting connections, with or without TLS.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;

use crate::actor::Peer;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// More have to wait.
const MAX_HANDSHAKES: usize = 256;

pub fn server_config(certificate: &[u8], private_key: &[u8]) -> Result<ServerConfig, String> {
    let chain = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate_file: {e}"))?;
    let key =
        PrivateKeyDer::from_pem_slice(private_key).map_err(|e| format!("private_key_file: {e}"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("the certificate and the private key: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

type Connection = (Box<dyn Stream>, SocketAddr);

pub struct Connections {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    /// Beside each other, so that a slow client does not stop the others.
    handshakes: JoinSet<Option<Connection>>,
}

impl Connections {
    pub async fn bind(address: SocketAddr, tls: Option<Arc<ServerConfig>>) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(address).await?,
            tls: tls.map(TlsAcceptor::from),
            handshakes: JoinSet::new(),
        })
    }
}

async fn handshake(tls: TlsAcceptor, stream: TcpStream, peer: SocketAddr) -> Option<Connection> {
    let problem = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await {
        Ok(Ok(stream)) => return Some((Box::new(stream), peer)),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "timed out".into(),
    };
    tracing::debug!(%peer, problem, "TLS handshake failed");
    None
}

impl Listener for Connections {
    type Io = Box<dyn Stream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> Connection {
        loop {
            tokio::select! {
                Some(done) = self.handshakes.join_next() => {
                    if let Ok(Some(connection)) = done {
                        return connection;
                    }
                }
                (stream, peer) = Listener::accept(&mut self.listener),
                    if self.handshakes.len() < MAX_HANDSHAKES =>
                {
                    match &self.tls {
                        None => return (Box::new(stream), peer),
                        Some(tls) => {
                            self.handshakes.spawn(handshake(tls.clone(), stream, peer));
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

impl Connected<IncomingStream<'_, Connections>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Connections>) -> Self {
        Self(*stream.remote_addr())
    }
}
