//! Where a request came from, and the way back.

use std::{io, net::SocketAddr, sync::Arc};

use ulna_proto::Code;

use super::discard::Discard;
use crate::{
    config::Config,
    listener::{
        radsec::Replies,
        socket::{Peer, Socket},
    },
};

pub enum Origin {
    Udp {
        socket: Arc<Socket>,
        /// As configured, which tells what the port is for.
        listener: SocketAddr,
        peer: Peer,
    },
    /// A connection serves for everything (RFC 6614 section 2.1).
    RadSec { peer: SocketAddr, replies: Replies },
}

/// Requests with equal identifiers are different ones if this differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Path {
    Udp {
        listener: SocketAddr,
        peer: SocketAddr,
    },
    /// The number of the connection, which is never used again.
    RadSec(u64),
}

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Service {
    Authentication,
    Accounting,
}

impl Origin {
    pub(super) fn peer(&self) -> SocketAddr {
        match self {
            Self::Udp { peer, .. } => peer.address,
            Self::RadSec { peer, .. } => *peer,
        }
    }

    /// Who shares a limit on Status-Server: an address, or a connection, as
    /// many clients may be behind the address of a connection.
    pub(super) fn asker(&self) -> SocketAddr {
        match self {
            Self::Udp { peer, .. } => SocketAddr::new(peer.address.ip(), 0),
            Self::RadSec { peer, .. } => *peer,
        }
    }

    pub(super) fn path(&self) -> Path {
        match self {
            Self::Udp { listener, peer, .. } => Path::Udp {
                listener: *listener,
                peer: peer.address,
            },
            Self::RadSec { replies, .. } => Path::RadSec(replies.connection()),
        }
    }

    /// As the semantic conventions of OpenTelemetry call it.
    pub(super) const fn transport(&self) -> &'static str {
        match self {
            Self::Udp { .. } => "udp",
            Self::RadSec { .. } => "tcp",
        }
    }

    pub(super) const fn is_radsec(&self) -> bool {
        matches!(self, Self::RadSec { .. })
    }

    pub(super) fn service(&self, config: &Config, code: Code) -> Result<Service, Discard> {
        let (authentication, accounting) = match self {
            Self::Udp { listener, .. } => {
                let accounting = config.accounting_on(*listener).is_some();
                (!accounting, accounting)
            }
            Self::RadSec { .. } => (true, config.accounting.is_some()),
        };
        match code {
            Code::ACCESS_REQUEST if authentication => Ok(Service::Authentication),
            Code::ACCOUNTING_REQUEST if accounting => Ok(Service::Accounting),
            _ => Err(Discard::UnsupportedCode),
        }
    }

    /// What Status-Server is answered with (RFC 5997 section 4.2).
    pub(super) fn status_code(&self, config: &Config) -> Code {
        match self.service(config, Code::ACCESS_REQUEST) {
            Ok(_) => Code::ACCESS_ACCEPT,
            Err(_) => Code::ACCOUNTING_RESPONSE,
        }
    }

    pub(super) async fn send(&self, reply: Arc<[u8]>) -> io::Result<()> {
        match self {
            Self::Udp { socket, peer, .. } => socket.send(&reply, peer).await,
            Self::RadSec { replies, .. } => replies.send(reply),
        }
    }
}
