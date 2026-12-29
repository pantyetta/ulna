//! How packets reach the server: over UDP, or in the TLS connection that a
//! switch keeps open (RadSec).

use std::{net::SocketAddr, sync::Arc};

use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use ulna_proto::{HEADER_LEN, MAX_PACKET_LEN};

use crate::{Result, tls::SERVER_NAME};

pub enum Transport {
    Udp(UdpSocket),
    RadSec(Box<TlsStream<TcpStream>>),
}

impl Transport {
    pub async fn udp(server: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(server).await?;
        Ok(Self::Udp(socket))
    }

    pub async fn radsec(server: SocketAddr, config: &Arc<ClientConfig>) -> Result<Self> {
        let stream = TcpStream::connect(server).await?;
        stream.set_nodelay(true)?;
        let connector = TlsConnector::from(Arc::clone(config));
        let name = ServerName::try_from(SERVER_NAME)?;
        let stream = connector.connect(name, stream).await?;
        Ok(Self::RadSec(Box::new(stream)))
    }

    pub async fn send(&mut self, packet: &[u8]) -> Result<()> {
        match self {
            Self::Udp(socket) => {
                socket.send(packet).await?;
            }
            Self::RadSec(stream) => {
                stream.write_all(packet).await?;
                stream.flush().await?;
            }
        }
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Udp(socket) => {
                let mut packet = vec![0; MAX_PACKET_LEN];
                let length = socket.recv(&mut packet).await?;
                packet.truncate(length);
                Ok(packet)
            }
            Self::RadSec(stream) => {
                let mut head = [0; 4];
                stream.read_exact(&mut head).await?;
                let [_, _, high, low] = head;
                let length = usize::from(u16::from_be_bytes([high, low]));
                if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&length) {
                    return Err("the server sent an invalid length".into());
                }
                let mut packet = head.to_vec();
                packet.resize(length, 0);
                let (_, rest) = packet.split_at_mut(head.len());
                stream.read_exact(rest).await?;
                Ok(packet)
            }
        }
    }
}
