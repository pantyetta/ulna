//! TLS over EAP: fragments (RFC 5216 section 3) around a TLS connection.

use std::io::Write;

use rustls::{ProtocolVersion, ServerConnection};
use zeroize::Zeroizing;

use crate::{packet::REQUEST_HEADER, tls_config::TlsConfig};

const LENGTH_INCLUDED: u8 = 0x80;
const MORE_FRAGMENTS: u8 = 0x40;
const START: u8 = 0x20;
/// RFC 5216 section 2.1.5 suggests this limit.
const MAX_MESSAGE: usize = 64 * 1024;
/// Flags and TLS Message Length.
const FRAGMENT_HEADER: usize = 5;

pub(crate) struct Tls {
    pub connection: ServerConnection,
    max_fragment: usize,
    incoming: Vec<u8>,
    announced: Option<usize>,
    outgoing: Vec<u8>,
    sent: usize,
}

pub(crate) enum Received {
    /// The peer has more to send and waits for an acknowledgement.
    Fragment,
    Acknowledgement,
    Message(Vec<u8>),
}

/// The packet makes no sense at this point and changed nothing.
#[derive(Debug)]
pub(crate) struct Invalid;

impl Tls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, rustls::Error> {
        Ok(Self {
            connection: ServerConnection::new(config.0.clone())?,
            max_fragment: max_packet
                .saturating_sub(REQUEST_HEADER + FRAGMENT_HEADER)
                .max(1),
            incoming: Vec::new(),
            announced: None,
            outgoing: Vec::new(),
            sent: 0,
        })
    }

    /// Type-Data of the request that opens the method.
    pub fn start() -> Vec<u8> {
        vec![START]
    }

    pub fn acknowledgement() -> Vec<u8> {
        vec![0]
    }

    pub fn has_pending(&self) -> bool {
        self.sent < self.outgoing.len()
    }

    /// Takes the Type-Data of a response.
    pub fn receive(&mut self, data: &[u8]) -> Result<Received, Invalid> {
        let (&flags, mut rest) = data.split_first().ok_or(Invalid)?;
        let more = flags & MORE_FRAGMENTS != 0;
        let mut announced = self.announced;
        if flags & LENGTH_INCLUDED != 0 {
            let (length, tail) = rest.split_first_chunk::<4>().ok_or(Invalid)?;
            let length = u32::from_be_bytes(*length) as usize;
            // Some peers repeat the length in every fragment.
            if length > MAX_MESSAGE || announced.is_some_and(|a| a != length) {
                return Err(Invalid);
            }
            announced = Some(length);
            rest = tail;
        }
        if rest.is_empty() {
            let idle = self.incoming.is_empty() && !more;
            return if idle {
                Ok(Received::Acknowledgement)
            } else {
                Err(Invalid)
            };
        }
        let total = self.incoming.len() + rest.len();
        let limit = announced.unwrap_or(MAX_MESSAGE);
        if total > limit || (!more && announced.is_some_and(|a| a != total)) {
            return Err(Invalid);
        }
        self.incoming.extend_from_slice(rest);
        if more {
            self.announced = announced;
            return Ok(Received::Fragment);
        }
        self.announced = None;
        Ok(Received::Message(std::mem::take(&mut self.incoming)))
    }

    /// Feeds a whole message to TLS and queues what it answers, which on an
    /// error is an alert.
    pub fn process(&mut self, mut message: &[u8]) -> Result<(), rustls::Error> {
        let mut result = Ok(());
        while !message.is_empty() && result.is_ok() {
            // Reading from a slice cannot fail; a full buffer is an error.
            if self.connection.read_tls(&mut message).unwrap_or(0) == 0 {
                result = Err(rustls::Error::General("TLS message not accepted".into()));
                break;
            }
            result = self.connection.process_new_packets().map(drop);
        }
        self.queue_output();
        result
    }

    /// Encrypts application data and queues it.
    pub fn send(&mut self, data: &[u8]) -> Result<(), rustls::Error> {
        self.connection
            .writer()
            .write_all(data)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        self.queue_output();
        Ok(())
    }

    fn queue_output(&mut self) {
        if !self.has_pending() {
            self.outgoing.clear();
            self.sent = 0;
        }
        while self.connection.wants_write() {
            // Writing to a Vec cannot fail.
            if self.connection.write_tls(&mut self.outgoing).unwrap_or(0) == 0 {
                break;
            }
        }
    }

    /// Type-Data of the next request.
    pub fn next_fragment(&mut self) -> Vec<u8> {
        let rest = self.outgoing.get(self.sent..).unwrap_or_default();
        let fragment = rest.get(..self.max_fragment).unwrap_or(rest);
        let first = self.sent == 0;
        let more = fragment.len() < rest.len();
        let mut data = Vec::with_capacity(FRAGMENT_HEADER + fragment.len());
        let mut flags = 0;
        if more {
            flags |= MORE_FRAGMENTS;
        }
        if first && more {
            flags |= LENGTH_INCLUDED;
        }
        data.push(flags);
        if first && more {
            data.extend_from_slice(&(self.outgoing.len() as u32).to_be_bytes());
        }
        data.extend_from_slice(fragment);
        self.sent += fragment.len();
        data
    }

    /// The MSK for a method: RFC 9190 section 2.3 for TLS 1.3, RFC 5216
    /// section 2.3 before.
    pub fn msk(&self, method: u8) -> Result<Zeroizing<[u8; 64]>, rustls::Error> {
        let context = [method];
        let (label, context): (&[u8], _) = if self.is_tls13() {
            (b"EXPORTER_EAP_TLS_Key_Material", Some(&context[..]))
        } else {
            (b"client EAP encryption", None)
        };
        // TLS 1.3 needs the full length even though half is unused.
        let mut material = Zeroizing::new([0; 128]);
        self.connection
            .export_keying_material(&mut material[..], label, context)?;
        let mut msk = Zeroizing::new([0; 64]);
        for (to, from) in msk.iter_mut().zip(material.iter()) {
            *to = *from;
        }
        Ok(msk)
    }

    pub fn is_tls13(&self) -> bool {
        self.connection.protocol_version() == Some(ProtocolVersion::TLSv1_3)
    }
}
