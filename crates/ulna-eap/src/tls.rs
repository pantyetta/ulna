//! A TLS server connection carried in EAP packets.

mod config;
pub(crate) mod fragments;

use std::io::{Read, Write};

use rustls::{Error, ProtocolVersion, ServerConnection};
use ulna_auth::Reason;
use zeroize::Zeroizing;

pub(crate) use self::config::TlsConfig;
pub use self::config::{ClientFiles, ServerFiles, TlsConfigError};
use self::fragments::{Incoming, Invalid, Outgoing, Received};
use crate::stage::Stage;

/// What a response means to the method.
pub(crate) enum Event {
    /// A message is still on its way, in either direction: send this.
    Continue(Vec<u8>),
    /// The peer has seen the whole message and has nothing to say.
    Acknowledged,
    Message(Vec<u8>),
}

pub(crate) struct Tls {
    pub connection: ServerConnection,
    /// What the last response was about. Those who use the tunnel know more.
    pub stage: Stage,
    incoming: Incoming,
    outgoing: Outgoing,
}

impl Tls {
    pub fn new(config: &TlsConfig, max_packet: usize) -> Result<Self, Error> {
        Ok(Self {
            connection: ServerConnection::new(config.0.clone())?,
            stage: Stage::TlsHandshake,
            incoming: Incoming::default(),
            outgoing: Outgoing::new(max_packet),
        })
    }

    /// Takes the Type-Data of a response.
    pub fn receive(&mut self, data: &[u8]) -> Result<Event, Invalid> {
        let received = self.incoming.receive(data)?;
        self.stage = if self.has_pending() || matches!(received, Received::Fragment) {
            Stage::TlsFragment
        } else {
            Stage::TlsHandshake
        };
        if self.has_pending() {
            return match received {
                Received::Acknowledgement => Ok(Event::Continue(self.next_fragment())),
                _ => Err(Invalid),
            };
        }
        Ok(match received {
            Received::Fragment => Event::Continue(fragments::acknowledgement()),
            Received::Acknowledgement => Event::Acknowledged,
            Received::Message(message) => Event::Message(message),
        })
    }

    pub fn has_pending(&self) -> bool {
        self.outgoing.is_pending()
    }

    pub fn next_fragment(&mut self) -> Vec<u8> {
        self.outgoing.next()
    }

    /// Feeds a whole message to TLS and queues what it answers, which on an
    /// error is an alert.
    pub fn process(&mut self, mut message: &[u8]) -> Result<(), Error> {
        // The certificates and keys. What comes later is quick.
        let _span = (self.connection.is_handshaking())
            .then(|| tracing::info_span!("tls.handshake").entered());
        let mut result = Ok(());
        while !message.is_empty() && result.is_ok() {
            // Reading from a slice cannot fail; a full buffer is an error.
            if self.connection.read_tls(&mut message).unwrap_or(0) == 0 {
                result = Err(Error::General("TLS message not accepted".into()));
                break;
            }
            result = self.connection.process_new_packets().map(drop);
        }
        self.queue_output();
        result
    }

    /// The application data received so far. Empty until the handshake is over.
    pub fn plaintext(&mut self) -> Zeroizing<Vec<u8>> {
        // A message is at most 64 KiB, so growing would leave no more than
        // that behind, but reserve to avoid copies of passwords.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(fragments::MAX_MESSAGE));
        if !self.connection.is_handshaking() {
            // Ends with WouldBlock, which only means "no more".
            let _ = self.connection.reader().read_to_end(&mut plaintext);
        }
        plaintext
    }

    /// Encrypts application data and queues it.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.connection
            .writer()
            .write_all(data)
            .map_err(|e| Error::General(e.to_string()))?;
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

    /// The MSK: RFC 9190 section 2.3 for TLS 1.3 and every method (RFC 9427
    /// section 2.1), otherwise under the method's own label.
    pub fn msk(&self, method: u8, label: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
        let context = [method];
        let (label, context) = if self.is_tls13() {
            (&b"EXPORTER_EAP_TLS_Key_Material"[..], Some(&context[..]))
        } else {
            (label, None)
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

pub(crate) fn failure_reason(error: &Error) -> Reason {
    match error {
        Error::InvalidCertificate(_) | Error::NoCertificatesPresented => {
            Reason::CertificateRejected
        }
        _ => Reason::TlsFailed,
    }
}
