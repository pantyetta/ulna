//! A UDP socket that replies from the address a request was sent to.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::AsRawFd,
};

use nix::{
    cmsg_space, libc,
    sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg,
        setsockopt, sockopt,
    },
};
use socket2::{Domain, Protocol, Type};
use tokio::{io::Interest, net::UdpSocket};

/// Holds the requests that arrive at once, such as when access points come back
/// after a power failure. The usual 208 KiB are full after 100 to 300 of them,
/// and the kernel drops the others. It gives no more than `net.core.rmem_max`.
const RECEIVE_BUFFER: usize = 4 << 20;

pub struct Socket {
    inner: UdpSocket,
}

/// Where a request came from, and which local address it was sent to.
#[derive(Clone, Copy)]
pub struct Peer {
    pub address: SocketAddr,
    local: Option<Local>,
}

#[derive(Clone, Copy)]
enum Local {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

impl Socket {
    /// Must be called inside a Tokio runtime.
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = socket2::Socket::new(
            Domain::for_address(address),
            Type::DGRAM.nonblocking().cloexec(),
            Some(Protocol::UDP),
        )?;
        if address.is_ipv6() {
            // Lets 0.0.0.0 and [::] share a port.
            socket.set_only_v6(true)?;
            setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        } else {
            setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
        }
        socket.set_recv_buffer_size(RECEIVE_BUFFER)?;
        socket.bind(&address.into())?;
        Ok(Self {
            inner: UdpSocket::from_std(socket.into())?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Cancel safe. A datagram longer than the buffer is cut short.
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Peer)> {
        self.inner
            .async_io(Interest::READABLE, || self.try_recv(buffer))
            .await
    }

    fn try_recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Peer)> {
        let mut control = cmsg_space!(libc::in6_pktinfo);
        let mut iov = [IoSliceMut::new(buffer)];
        let message = recvmsg::<SockaddrStorage>(
            self.inner.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let address = message
            .address
            .as_ref()
            .and_then(to_std)
            .ok_or_else(|| io::Error::other("datagram without a source address"))?;
        let local = message.cmsgs()?.find_map(|c| match c {
            ControlMessageOwned::Ipv4PacketInfo(info) => Some(Local::V4(info)),
            ControlMessageOwned::Ipv6PacketInfo(info) => Some(Local::V6(info)),
            _ => None,
        });
        Ok((message.bytes, Peer { address, local }))
    }

    pub async fn send(&self, datagram: &[u8], peer: &Peer) -> io::Result<()> {
        self.inner
            .async_io(Interest::WRITABLE, || self.try_send(datagram, peer))
            .await
    }

    fn try_send(&self, datagram: &[u8], peer: &Peer) -> io::Result<()> {
        let iov = [IoSlice::new(datagram)];
        let to = SockaddrStorage::from(peer.address);
        let send = |control: &[ControlMessage<'_>]| {
            sendmsg(
                self.inner.as_raw_fd(),
                &iov,
                control,
                MsgFlags::empty(),
                Some(&to),
            )
        };
        match peer.local {
            // Interface 0 leaves the choice of route to the kernel.
            Some(Local::V4(info)) => send(&[ControlMessage::Ipv4PacketInfo(&libc::in_pktinfo {
                ipi_ifindex: 0,
                ..info
            })]),
            Some(Local::V6(info)) => send(&[ControlMessage::Ipv6PacketInfo(&info)]),
            None => send(&[]),
        }?;
        Ok(())
    }
}

fn to_std(address: &SockaddrStorage) -> Option<SocketAddr> {
    let v4 = address
        .as_sockaddr_in()
        .map(|a| SocketAddrV4::from(*a).into());
    v4.or_else(|| {
        address
            .as_sockaddr_in6()
            .map(|a| SocketAddrV6::from(*a).into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replies_come_from_the_address_the_request_was_sent_to() {
        // All of 127.0.0.0/8 is local on Linux; the default source is 127.0.0.1.
        let server = Socket::bind("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = server.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", ("127.0.0.2", port)).await.unwrap();

        let mut buffer = [0; 16];
        let (len, peer) = server.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"ping");
        assert_eq!(peer.address, client.local_addr().unwrap());
        server.send(b"pong", &peer).await.unwrap();
        let (_, from) = client.recv_from(&mut buffer).await.unwrap();
        assert_eq!(from, SocketAddr::from(([127, 0, 0, 2], port)));
    }

    #[tokio::test]
    async fn a_burst_waits_until_it_is_read() {
        const BURST: usize = 400;
        let server = Socket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        for _ in 0..BURST {
            client.send(&[0; 100]).await.unwrap();
        }
        let mut buffer = [0; 100];
        let read = async {
            for _ in 0..BURST {
                server.recv(&mut buffer).await.unwrap();
            }
        };
        let limit = std::time::Duration::from_secs(5);
        tokio::time::timeout(limit, read).await.unwrap();
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_wildcards_share_a_port() {
        let v4 = Socket::bind("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = Socket::bind(SocketAddr::from(([0u16; 8], port))).unwrap();
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        client.send_to(b"ping", ("::1", port)).await.unwrap();
        let mut buffer = [0; 16];
        let (_, peer) = v6.recv(&mut buffer).await.unwrap();
        v6.send(b"pong", &peer).await.unwrap();
        assert_eq!(client.recv_from(&mut buffer).await.unwrap().0, 4);
    }
}
