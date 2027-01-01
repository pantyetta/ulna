//! RADIUS over TLS (RFC 6614, design 0018).

mod connection;
mod framing;
pub mod tls;

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockRef, TcpKeepalive, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;
use ulna_telemetry::metrics::Metrics;

pub use self::connection::Replies;
use crate::{clients::StoredClients, config::SharedConfig, pipeline::Pipeline};

/// More have to wait.
const MAX_HANDSHAKES: usize = 256;
const BACKLOG: i32 = 1024;
/// Notices a client that is gone after about two minutes.
const KEEPALIVE: TcpKeepalive = TcpKeepalive::new()
    .with_time(Duration::from_secs(60))
    .with_interval(Duration::from_secs(20))
    .with_retries(3);

/// What every connection needs.
pub(super) struct Shared {
    pub pipeline: Arc<Pipeline>,
    pub config: SharedConfig,
    pub stored_clients: Arc<StoredClients>,
    pub metrics: Metrics,
    /// Ends the connections, but not the requests being processed.
    pub stop: CancellationToken,
    handshakes: Arc<Semaphore>,
    open: AtomicUsize,
    last_log: Mutex<Option<Instant>>,
}

impl Shared {
    pub fn new(
        pipeline: Arc<Pipeline>,
        config: SharedConfig,
        stored_clients: Arc<StoredClients>,
        metrics: Metrics,
    ) -> Self {
        Self {
            pipeline,
            config,
            stored_clients,
            metrics,
            stop: CancellationToken::new(),
            handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
            open: AtomicUsize::new(0),
            last_log: Mutex::default(),
        }
    }

    /// Once a second, for what anyone can cause.
    fn may_log(&self) -> bool {
        let mut last = self.last_log.lock().unwrap_or_else(PoisonError::into_inner);
        let may = last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
        if may {
            *last = Some(Instant::now());
        }
        may
    }
}

/// Counts a connection for as long as it is open.
struct Open(Arc<Shared>);

impl Open {
    fn new(shared: &Arc<Shared>, max: usize) -> Option<Self> {
        (shared.open)
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        shared.metrics.radsec_connections(1);
        Some(Self(Arc::clone(shared)))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
        self.0.metrics.radsec_connections(-1);
    }
}

/// Must be called inside a Tokio runtime.
pub(super) fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        Domain::for_address(address),
        Type::STREAM.nonblocking().cloexec(),
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        // Lets 0.0.0.0 and [::] share a port.
        socket.set_only_v6(true)?;
    }
    // Or a restart would have to wait for the old connections to time out.
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(BACKLOG)?;
    TcpListener::from_std(socket.into())
}

pub(super) async fn accept(shared: Arc<Shared>, address: SocketAddr, listener: TcpListener) {
    loop {
        // Never fails: the semaphore is not closed.
        let Ok(handshake) = Arc::clone(&shared.handshakes).acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%address, %error, "cannot accept a connection");
                // Never spin on an error that repeats.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let max = (shared.config.load().radsec.as_ref()).map_or(0, |r| r.max_connections.get());
        let Some(open) = Open::new(&shared, max) else {
            shared.metrics.radsec_handshake("full");
            if shared.may_log() {
                tracing::warn!(peer = %peer.ip(), max, "too many RadSec connections, refusing another");
            }
            continue;
        };
        if let Err(error) = prepare(&stream) {
            tracing::debug!(peer = %peer.ip(), %error, "cannot set the options of a connection");
        }
        let task = connection::run(Arc::clone(&shared), stream, peer, handshake);
        shared.pipeline.tasks.spawn(async move {
            task.await;
            drop(open);
        });
    }
}

fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    SockRef::from(stream).set_tcp_keepalive(&KEEPALIVE)
}
