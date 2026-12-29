//! The set of listening sockets, which a reload may change.

pub(crate) mod socket;

use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::task::AbortHandle;
use ulna_proto::MAX_PACKET_LEN;

use self::socket::Socket;
use crate::pipeline::Pipeline;

#[derive(Debug, thiserror::Error)]
#[error("cannot listen on {address}: {source}")]
pub struct BindError {
    address: SocketAddr,
    source: io::Error,
}

pub struct Listeners {
    pipeline: Arc<Pipeline>,
    running: HashMap<SocketAddr, AbortHandle>,
}

/// Sockets that are open but not read yet.
pub struct Prepared {
    wanted: Vec<SocketAddr>,
    opened: Vec<(SocketAddr, Socket)>,
}

impl Listeners {
    #[must_use]
    pub fn new(pipeline: Arc<Pipeline>) -> Self {
        Self {
            pipeline,
            running: HashMap::new(),
        }
    }

    /// Opens the sockets that are missing. Changes nothing on failure.
    pub fn prepare(&self, wanted: &[SocketAddr]) -> Result<Prepared, BindError> {
        let opened = wanted
            .iter()
            .filter(|a| !self.running.contains_key(a))
            .map(|&address| match Socket::bind(address) {
                Ok(socket) => Ok((address, socket)),
                Err(source) => Err(BindError { address, source }),
            })
            .collect::<Result<_, _>>()?;
        Ok(Prepared {
            wanted: wanted.to_vec(),
            opened,
        })
    }

    /// Starts reading the new sockets and closes those no longer wanted.
    pub fn switch(&mut self, prepared: Prepared) {
        for (address, socket) in prepared.opened {
            if let Ok(bound) = socket.local_addr() {
                tracing::info!(address = %bound, "listening");
            }
            let task = tokio::spawn(read(Arc::clone(&self.pipeline), address, Arc::new(socket)));
            self.running.insert(address, task.abort_handle());
        }
        self.running.retain(|address, task| {
            let keep = prepared.wanted.contains(address);
            if !keep {
                // Requests already accepted keep the socket until answered.
                task.abort();
                tracing::info!(%address, "no longer listening");
            }
            keep
        });
    }

    /// Stops reading, then waits for the requests being processed.
    pub async fn shutdown(self, timeout: Duration) {
        for task in self.running.values() {
            task.abort();
        }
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
                    pipeline.receive(&socket, address, datagram, peer);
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
