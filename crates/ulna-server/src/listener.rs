//! The set of listening sockets, which a reload may change.

pub(crate) mod radsec;
pub(crate) mod socket;

use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::TcpListener, task::AbortHandle};
use ulna_proto::MAX_PACKET_LEN;
use ulna_telemetry::metrics::Metrics;

use self::socket::Socket;
use crate::{clients::StoredClients, config::SharedConfig, pipeline::Pipeline};

/// Where to wait for clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Udp(SocketAddr),
    RadSec(SocketAddr),
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(address) => write!(f, "{address}"),
            Self::RadSec(address) => write!(f, "{address} for RadSec"),
        }
    }
}

enum Open {
    Udp(SocketAddr, Socket),
    RadSec(SocketAddr, TcpListener),
}

impl Open {
    fn new(endpoint: Endpoint) -> io::Result<Self> {
        Ok(match endpoint {
            Endpoint::Udp(address) => Self::Udp(address, Socket::bind(address)?),
            Endpoint::RadSec(address) => Self::RadSec(address, radsec::bind(address)?),
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("cannot listen on {endpoint}: {source}")]
pub struct BindError {
    endpoint: Endpoint,
    source: io::Error,
}

pub struct Listeners {
    pipeline: Arc<Pipeline>,
    radsec: Arc<radsec::Shared>,
    running: HashMap<Endpoint, AbortHandle>,
}

/// Sockets that are open but not read yet.
pub struct Prepared {
    wanted: Vec<Endpoint>,
    opened: Vec<(Endpoint, Open)>,
}

impl Listeners {
    #[must_use]
    pub fn new(
        pipeline: Arc<Pipeline>,
        config: SharedConfig,
        stored_clients: Arc<StoredClients>,
        metrics: Metrics,
    ) -> Self {
        let radsec = radsec::Shared::new(Arc::clone(&pipeline), config, stored_clients, metrics);
        Self {
            pipeline,
            radsec: Arc::new(radsec),
            running: HashMap::new(),
        }
    }

    /// Opens the sockets that are missing. Changes nothing on failure.
    pub fn prepare(&self, wanted: &[Endpoint]) -> Result<Prepared, BindError> {
        let opened = wanted
            .iter()
            .filter(|a| !self.running.contains_key(a))
            .map(|&endpoint| match Open::new(endpoint) {
                Ok(open) => Ok((endpoint, open)),
                Err(source) => Err(BindError { endpoint, source }),
            })
            .collect::<Result<_, _>>()?;
        Ok(Prepared {
            wanted: wanted.to_vec(),
            opened,
        })
    }

    /// Starts reading the new sockets and closes those no longer wanted.
    pub fn switch(&mut self, prepared: Prepared) {
        for (endpoint, open) in prepared.opened {
            let task = match open {
                Open::Udp(address, socket) => {
                    if let Ok(bound) = socket.local_addr() {
                        tracing::info!(address = %bound, "listening");
                    }
                    tokio::spawn(read(Arc::clone(&self.pipeline), address, Arc::new(socket)))
                }
                Open::RadSec(address, listener) => {
                    if let Ok(bound) = listener.local_addr() {
                        tracing::info!(address = %bound, "listening for RadSec");
                    }
                    tokio::spawn(radsec::accept(Arc::clone(&self.radsec), address, listener))
                }
            };
            self.running.insert(endpoint, task.abort_handle());
        }
        self.running.retain(|endpoint, task| {
            let keep = prepared.wanted.contains(endpoint);
            if !keep {
                // Requests already accepted keep the socket until answered, and
                // connections stay open.
                task.abort();
                tracing::info!(address = %endpoint, "no longer listening");
            }
            keep
        });
    }

    /// Stops reading, then waits for the requests being processed.
    pub async fn shutdown(self, timeout: Duration) {
        for task in self.running.values() {
            task.abort();
        }
        self.radsec.stop.cancel();
        self.pipeline.tasks.close();
        if tokio::time::timeout(timeout, self.pipeline.tasks.wait())
            .await
            .is_err()
        {
            let unanswered = self.pipeline.tasks.len();
            tracing::warn!(unanswered, "gave up waiting for requests");
        }
    }
}

async fn read(pipeline: Arc<Pipeline>, address: SocketAddr, socket: Arc<Socket>) {
    // Anything beyond the largest packet is padding.
    let mut buffer = vec![0; MAX_PACKET_LEN];
    loop {
        match socket.recv(&mut buffer).await {
            Ok((len, peer)) => {
                if let Some(datagram) = buffer.get(..len) {
                    pipeline.receive_datagram(&socket, address, datagram, peer);
                }
            }
            Err(error) => {
                tracing::warn!(%address, %error, "cannot receive");
                // Never spin on an error that repeats.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}
