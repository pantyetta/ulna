//! Finding the packets in a stream of octets.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};
use ulna_proto::{HEADER_LEN, MAX_PACKET_LEN};

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("a packet with Length {0}, outside {HEADER_LEN} to {MAX_PACKET_LEN}")]
    Length(usize),
    #[error("the connection ended within a packet")]
    Incomplete,
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub struct Packets<R> {
    reader: R,
    /// Begins with a packet, of which the end may still be missing.
    received: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Packets<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            received: Vec::new(),
        }
    }

    /// `None` at the end. Cancel safe.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        loop {
            if let Some(length) = self.complete()? {
                return Ok(Some(self.received.drain(..length).collect()));
            }
            self.received.reserve(MAX_PACKET_LEN);
            if self.reader.read_buf(&mut self.received).await? == 0 {
                return if self.received.is_empty() {
                    Ok(None)
                } else {
                    Err(FrameError::Incomplete)
                };
            }
        }
    }

    /// The length of the first packet if all of it is there.
    fn complete(&self) -> Result<Option<usize>, FrameError> {
        let Some(&[_, _, high, low]) = self.received.first_chunk() else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&length) {
            return Err(FrameError::Length(length));
        }
        Ok((self.received.len() >= length).then_some(length))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn packet(identifier: u8, length: u16) -> Vec<u8> {
        let mut packet = vec![0; usize::from(length)];
        packet[0] = 1;
        packet[1] = identifier;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet
    }

    #[tokio::test]
    async fn borders_do_not_depend_on_how_the_octets_arrive() {
        let sent = [packet(1, 20), packet(2, 4096), packet(3, 21)];
        for chunk in [1, 7, 20, 4095, 10_000] {
            let (mut writer, reader) = tokio::io::duplex(64);
            let stream = sent.concat();
            tokio::spawn(async move {
                for part in stream.chunks(chunk) {
                    writer.write_all(part).await.unwrap();
                }
            });
            let mut packets = Packets::new(reader);
            for expected in &sent {
                assert_eq!(packets.next().await.unwrap().as_ref(), Some(expected));
            }
            assert!(packets.next().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn nothing_is_lost_when_waiting_is_cancelled() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut packets = Packets::new(reader);
        for part in packet(1, 30).chunks(9) {
            let wait = std::time::Duration::from_millis(1);
            assert!(tokio::time::timeout(wait, packets.next()).await.is_err());
            writer.write_all(part).await.unwrap();
        }
        assert_eq!(packets.next().await.unwrap(), Some(packet(1, 30)));
    }

    #[tokio::test]
    async fn impossible_lengths_and_partial_packets_are_errors() {
        for length in [0u16, 19, 4097, u16::MAX] {
            let [high, low] = length.to_be_bytes();
            let header = [1, 1, high, low];
            let mut packets = Packets::new(&header[..]);
            let result = packets.next().await;
            assert!(matches!(result, Err(FrameError::Length(l)) if l == usize::from(length)));
        }
        let mut packets = Packets::new(&[1, 1, 0, 20, 0][..]);
        assert!(matches!(packets.next().await, Err(FrameError::Incomplete)));
    }
}
