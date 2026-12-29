//! A TLS server connection carried in EAP packets.

mod config;
pub(crate) mod fragments;

use std::io::Write;

use rustls::{ProtocolVersion, ServerConnection};
use zeroize::Zeroizing;

pub use self::config::{TlsConfig, TlsConfigError, TlsFiles};
use self::fragments::{Incoming, Invalid, Outgoing, Received};

pub(crate) struct Tls {
    pub connection: ServerConnection,
    incoming: Incoming,
    outgoing: Outgoing,
}

impl Tls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, rustls::Error> {
        Ok(Self {
            connection: ServerConnection::new(config.0.clone())?,
            incoming: Incoming::default(),
            outgoing: Outgoing::new(max_packet),
        })
    }

    pub fn receive(&mut self, data: &[u8]) -> Result<Received, Invalid> {
        self.incoming.receive(data)
    }

    pub fn has_pending(&self) -> bool {
        self.outgoing.is_pending()
    }

    pub fn next_fragment(&mut self) -> Vec<u8> {
        self.outgoing.next()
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
        let buffer = self.outgoing.buffer();
        while self.connection.wants_write() {
            // Writing to a Vec cannot fail.
            if self.connection.write_tls(buffer).unwrap_or(0) == 0 {
                break;
            }
        }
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
