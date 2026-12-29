//! One connection, from the handshake to its end.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::TcpStream,
    sync::{
        OwnedSemaphorePermit, Semaphore,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_rustls::server::TlsStream;

use super::{
    Shared,
    framing::{FrameError, Packets},
    tls::dns_names,
};
use crate::{
    clients::{Client, ClientTable, Unmatched, find_by_certificate},
    config::Config,
    pipeline::{Discard, Origin},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often to check whether the client may still be connected.
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// As many as there are identifiers. Beyond that, nothing is read.
const MAX_UNANSWERED: usize = 256;

type Slot = Arc<OwnedSemaphorePermit>;
type Reply = (Arc<[u8]>, Slot);

/// The way back for the replies to one request.
pub struct Replies {
    connection: u64,
    queue: UnboundedSender<Reply>,
    /// Taken by the request until its reply is sent, which limits the queue.
    slot: Slot,
}

impl Replies {
    pub fn connection(&self) -> u64 {
        self.connection
    }

    pub fn send(&self, reply: Arc<[u8]>) -> io::Result<()> {
        (self.queue.send((reply, Arc::clone(&self.slot))))
            .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "the connection is closed"))
    }
}

#[derive(Debug, thiserror::Error)]
enum Refused {
    #[error("RadSec is no longer configured")]
    Disabled,
    #[error("the certificate is not valid: {0}")]
    Certificate(rustls::Error),
    #[error(transparent)]
    Client(#[from] Unmatched),
}

#[derive(Debug, thiserror::Error)]
enum Closed {
    #[error("the client closed it")]
    ByClient,
    #[error("the server is stopping")]
    Stopping,
    #[error("the client does not take its replies")]
    Writing,
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error(transparent)]
    Reading(#[from] FrameError),
    #[error("a packet that no working client sends: {}", .0.as_str())]
    Violation(Discard),
}

/// What the client showed in the handshake.
struct Identity {
    peer: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    names: Vec<String>,
}

/// The client, as of a certain configuration.
struct Access {
    config: Arc<Config>,
    stored: Arc<ClientTable>,
    client: Arc<Client>,
}

impl Identity {
    fn check(&self, shared: &Shared) -> Result<Access, Refused> {
        let config = shared.config.load_full();
        let stored = Arc::clone(&*shared.stored_clients.table());
        let radsec = config.radsec.as_ref().ok_or(Refused::Disabled)?;
        (radsec.tls.verify(&self.chain)).map_err(Refused::Certificate)?;
        let tables = [&config.clients, &*stored];
        let client = find_by_certificate(tables, &self.names, self.peer.ip())?;
        Ok(Access {
            config,
            stored,
            client,
        })
    }
}

impl Access {
    fn is_current(&self, shared: &Shared) -> bool {
        Arc::ptr_eq(&self.config, &shared.config.load())
            && Arc::ptr_eq(&self.stored, &shared.stored_clients.table())
    }
}

pub(super) async fn run(
    shared: Arc<Shared>,
    stream: TcpStream,
    peer: SocketAddr,
    handshake: OwnedSemaphorePermit,
) {
    let Some(stream) = shake_hands(&shared, stream, peer).await else {
        return;
    };
    let chain = (stream.get_ref().1.peer_certificates())
        .map(|chain| chain.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default();
    drop(handshake);
    let mut identity = Identity {
        peer,
        chain,
        names: Vec::new(),
    };
    identity.names = identity.chain.first().map(dns_names).unwrap_or_default();
    let access = match identity.check(&shared) {
        Ok(access) => access,
        Err(reason) => {
            shared.metrics.radsec_handshake("refused");
            let names = identity.names.join(" ");
            tracing::warn!(%peer, names, %reason, "RadSec client refused");
            close(stream).await;
            return;
        }
    };
    shared.metrics.radsec_handshake("accepted");
    let client = access.client.name.clone();
    tracing::info!(%peer, client, "RadSec client connected");

    let (reader, writer) = tokio::io::split(stream);
    let (queue, replies) = unbounded_channel();
    // Reading drops the queue at its end. Writing ends after the last reply.
    let (reason, ()) = tokio::join!(
        read(&shared, reader, &identity, access, queue),
        write(writer, replies)
    );
    match reason {
        Closed::ByClient | Closed::Stopping => {
            tracing::info!(%peer, client, %reason, "RadSec connection closed");
        }
        _ => tracing::warn!(%peer, client, %reason, "RadSec connection closed"),
    }
}

async fn shake_hands(
    shared: &Shared,
    stream: TcpStream,
    peer: SocketAddr,
) -> Option<TlsStream<TcpStream>> {
    let config = shared.config.load_full();
    let accept = config.radsec.as_ref()?.tls.acceptor().accept(stream);
    let problem = tokio::select! {
        () = shared.stop.cancelled() => return None,
        result = timeout(HANDSHAKE_TIMEOUT, accept) => match result {
            Ok(Ok(stream)) => return Some(stream),
            Ok(Err(error)) => error,
            Err(_) => io::ErrorKind::TimedOut.into(),
        }
    };
    shared.metrics.radsec_handshake("failed");
    // Load balancers do that to see whether somebody listens.
    let is_probe = problem.kind() == io::ErrorKind::UnexpectedEof;
    if !is_probe && shared.may_log() {
        tracing::warn!(%peer, %problem, "RadSec handshake failed");
    } else {
        tracing::debug!(%peer, %problem, "RadSec handshake failed");
    }
    None
}

async fn read(
    shared: &Shared,
    reader: ReadHalf<TlsStream<TcpStream>>,
    identity: &Identity,
    mut access: Access,
    queue: UnboundedSender<Reply>,
) -> Closed {
    static NEXT_NUMBER: AtomicU64 = AtomicU64::new(0);
    let connection = NEXT_NUMBER.fetch_add(1, Ordering::Relaxed);
    let slots = Arc::new(Semaphore::new(MAX_UNANSWERED));
    let mut packets = Packets::new(reader);
    let mut checks = interval_at(Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
    checks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let next = async {
            // Never fails: the semaphore is not closed.
            let slot = Arc::clone(&slots).acquire_owned().await.ok();
            (slot, packets.next().await)
        };
        let (slot, packet) = tokio::select! {
            () = shared.stop.cancelled() => return Closed::Stopping,
            () = queue.closed() => return Closed::Writing,
            _ = checks.tick() => {
                match identity.check(shared) {
                    Ok(checked) => access = checked,
                    Err(refused) => return refused.into(),
                }
                continue;
            }
            next = next => next,
        };
        let (slot, packet) = match (slot, packet) {
            (Some(slot), Ok(Some(packet))) => (Arc::new(slot), packet),
            (_, Err(error)) => return error.into(),
            _ => return Closed::ByClient,
        };
        if !access.is_current(shared) {
            match identity.check(shared) {
                Ok(checked) => access = checked,
                Err(refused) => return refused.into(),
            }
        }
        let origin = Origin::RadSec {
            peer: identity.peer,
            replies: Replies {
                connection,
                queue: queue.clone(),
                slot,
            },
        };
        let (config, client) = (Arc::clone(&access.config), Arc::clone(&access.client));
        if let Err(reason) = shared.pipeline.receive(packet, config, client, origin)
            && reason.is_violation()
        {
            return Closed::Violation(reason);
        }
    }
}

/// Ends when nobody can send a reply any more, or the client takes none.
async fn write(mut writer: WriteHalf<TlsStream<TcpStream>>, mut replies: UnboundedReceiver<Reply>) {
    while let Some((reply, _slot)) = replies.recv().await {
        let sent = timeout(WRITE_TIMEOUT, async {
            // One record for each packet.
            writer.write_all(&reply).await?;
            writer.flush().await
        });
        if !matches!(sent.await, Ok(Ok(()))) {
            return;
        }
    }
    close(writer).await;
}

/// Says goodbye. If the client does not listen, nothing is lost.
async fn close(mut stream: impl AsyncWrite + Unpin) {
    let _ = timeout(WRITE_TIMEOUT, stream.shutdown()).await;
}
