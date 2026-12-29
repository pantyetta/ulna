//! EAP-TLS, and the tunnel of EAP-TTLS and PEAP.

use std::{
    io::{ErrorKind, Read, Write},
    sync::Arc,
};

use rustls::{ClientConfig, ClientConnection, pki_types::ServerName};

use super::{Peer, TYPE_IDENTITY, Tunnel, parse, response};
use crate::Result;

const SERVER_NAME: &str = "radius.example.com";
const TYPE_EAP_TLS: u8 = 13;
/// As common devices do.
const FRAGMENT: usize = 1400;
const LENGTH_INCLUDED: u8 = 0x80;
const MORE_FRAGMENTS: u8 = 0x40;

pub struct TlsPeer {
    tls: ClientConnection,
    user: String,
    inside: Option<(Tunnel, &'static str)>,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
}

impl TlsPeer {
    /// EAP-TLS.
    pub fn with_certificate(user: String, config: &Arc<ClientConfig>) -> Result<Self> {
        Self::new(user, None, config)
    }

    pub fn with_tunnel(
        tunnel: Tunnel,
        user: String,
        password: &'static str,
        config: &Arc<ClientConfig>,
    ) -> Result<Self> {
        Self::new(user, Some((tunnel, password)), config)
    }

    fn new(
        user: String,
        inside: Option<(Tunnel, &'static str)>,
        config: &Arc<ClientConfig>,
    ) -> Result<Self> {
        let name = ServerName::try_from(SERVER_NAME)?;
        Ok(Self {
            tls: ClientConnection::new(Arc::clone(config), name)?,
            user,
            inside,
            incoming: vec![],
            outgoing: vec![],
        })
    }

    fn eap_type(&self) -> u8 {
        self.inside.map_or(TYPE_EAP_TLS, |(t, _)| t.eap_type())
    }

    /// Takes a whole message of the server and prepares the answer.
    fn process(&mut self) -> Result<()> {
        let message = std::mem::take(&mut self.incoming);
        let mut rest = &message[..];
        while !rest.is_empty() {
            self.tls.read_tls(&mut rest)?;
            self.tls.process_new_packets()?;
        }
        if let (false, Some((tunnel, password))) = (self.tls.is_handshaking(), self.inside) {
            let mut received = vec![];
            match self.tls.reader().read_to_end(&mut received) {
                Err(e) if e.kind() != ErrorKind::WouldBlock => return Err(e.into()),
                _ => {}
            }
            let answer = tunnel.answer(&self.user, password, &received)?;
            self.tls.writer().write_all(&answer)?;
        }
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.outgoing)?;
        }
        Ok(())
    }

    /// Only an acknowledgement if there is nothing to send.
    fn next_fragment(&mut self, first: bool) -> Vec<u8> {
        let total = self.outgoing.len();
        let part: Vec<u8> = self.outgoing.drain(..total.min(FRAGMENT)).collect();
        let mut data = match (first, self.outgoing.is_empty()) {
            (_, true) => vec![0],
            (false, false) => vec![MORE_FRAGMENTS],
            (true, false) => {
                let mut head = vec![LENGTH_INCLUDED | MORE_FRAGMENTS];
                head.extend((total as u32).to_be_bytes());
                head
            }
        };
        data.extend(part);
        data
    }
}

impl Peer for TlsPeer {
    fn identity(&self) -> Vec<u8> {
        response(0, TYPE_IDENTITY, b"anonymous")
    }

    fn answer(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let (identifier, kind, [flags, data @ ..]) = parse(request)? else {
            return Err("the request is cut off".into());
        };
        if kind != self.eap_type() {
            return Err(format!("the server wants EAP type {kind}").into());
        }
        let reply = if self.outgoing.is_empty() {
            let skip = if flags & LENGTH_INCLUDED != 0 { 4 } else { 0 };
            self.incoming.extend(data.iter().skip(skip));
            if flags & MORE_FRAGMENTS != 0 {
                vec![0]
            } else {
                self.process()?;
                self.next_fragment(true)
            }
        } else {
            // An acknowledgement.
            self.next_fragment(false)
        };
        Ok(response(identifier, kind, &reply))
    }
}
