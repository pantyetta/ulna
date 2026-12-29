//! The other end of a conversation.

use std::{
    io::{Read, Write},
    sync::Arc,
};

use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, SupportedProtocolVersion,
    crypto::aws_lc_rs,
    pki_types::{PrivateKeyDer, ServerName},
};
use ulna_auth::{Login, Reason, Verdict};
use ulna_eap::*;

use crate::pki::{Ca, Leaf};

/// Given what came through the tunnel, says what to send through it.
type Tunnel = Box<dyn FnMut(&ClientConnection, &[u8]) -> Vec<u8>>;

pub struct Peer {
    pub tls: ClientConnection,
    /// Application data from the server.
    pub received: Vec<u8>,
    pub tunnel: Tunnel,
    eap_type: u8,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    fragment: usize,
}

impl Peer {
    pub fn new(
        eap_type: u8,
        trusted: &Ca,
        own: Option<Leaf>,
        version: &'static SupportedProtocolVersion,
        fragment: usize,
    ) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(trusted.certificate.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots);
        let config = match own {
            Some(l) => builder
                .with_client_auth_cert(
                    vec![l.certificate.der().clone()],
                    PrivateKeyDer::try_from(l.key.serialize_der()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let name = ServerName::try_from("radius.example").unwrap();
        Self {
            tls: ClientConnection::new(Arc::new(config), name).unwrap(),
            received: vec![],
            tunnel: Box::new(|_, _| vec![]),
            eap_type,
            incoming: vec![],
            outgoing: vec![],
            fragment,
        }
    }

    /// Answers one EAP-Request.
    fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        assert_eq!((request[0], request[4]), (1, self.eap_type));
        assert_eq!(
            usize::from(u16::from_be_bytes([request[2], request[3]])),
            request.len()
        );
        if !self.outgoing.is_empty() {
            assert_eq!(request[5..], [0], "expected an acknowledgement");
            let data = self.next_fragment(false);
            return response(request[1], self.eap_type, &data);
        }
        let (flags, mut data) = (request[5], &request[6..]);
        if flags & 0x80 != 0 {
            data = &data[4..];
        }
        self.incoming.extend_from_slice(data);
        let mut reply = vec![0];
        if flags & 0x40 == 0 {
            self.process();
            reply = self.next_fragment(true);
        }
        response(request[1], self.eap_type, &reply)
    }

    fn process(&mut self) {
        let message = std::mem::take(&mut self.incoming);
        let mut rest = &message[..];
        let mut failed = false;
        while !rest.is_empty() && !failed {
            self.tls.read_tls(&mut rest).unwrap();
            failed = self.tls.process_new_packets().is_err();
        }
        if !failed && !self.tls.is_handshaking() {
            let mut plain = vec![];
            let _ = self.tls.reader().read_to_end(&mut plain);
            let answer = (self.tunnel)(&self.tls, &plain);
            self.received.extend(plain);
            self.tls.writer().write_all(&answer).unwrap();
        }
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.outgoing).unwrap();
        }
    }

    fn next_fragment(&mut self, first: bool) -> Vec<u8> {
        let total = self.outgoing.len();
        let part: Vec<u8> = self.outgoing.drain(..total.min(self.fragment)).collect();
        let mut data = match (first, self.outgoing.is_empty()) {
            (_, true) => vec![0],
            (false, false) => vec![0x40],
            (true, false) => [&[0xc0][..], &(total as u32).to_be_bytes()].concat(),
        };
        data.extend(part);
        data
    }

    /// The key as the peer derives it; `label` is that of TLS 1.2.
    pub fn msk(&self, label: &[u8]) -> Vec<u8> {
        let context = [self.eap_type];
        let (label, context) = if self.tls.protocol_version() == Some(ProtocolVersion::TLSv1_3) {
            (&b"EXPORTER_EAP_TLS_Key_Material"[..], Some(&context[..]))
        } else {
            (label, None)
        };
        self.tls
            .export_keying_material(vec![0; 128], label, context)
            .unwrap()[..64]
            .to_vec()
    }
}

pub fn response(identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let length = (5 + data.len() as u16).to_be_bytes();
    [&[2, identifier, length[0], length[1], kind], data].concat()
}

/// Runs a conversation to its end. `check` stands for the user store.
pub fn converse(
    config: &Config,
    peer: &mut Peer,
    mtu: Option<usize>,
    check: impl Fn(&Login) -> Verdict,
) -> Step {
    let (mut session, mut step) = Session::start(config, &response(9, 1, b"anonymous"), mtu);
    let limit = config.fragment_size.min(mtu.unwrap_or(usize::MAX));
    let mut expected_id = 10;
    loop {
        step = match step {
            Step::Request(request) => {
                assert!(request.len() <= limit, "{} > {limit}", request.len());
                assert_eq!(request[1], expected_id, "each request has a new identifier");
                expected_id += 1;
                session.respond(&peer.answer(&request))
            }
            Step::Authenticate(login) => {
                let verdict = check(&login);
                let reason = verdict.reason();
                let step = session.authenticated(verdict);
                if matches!(step, Step::Request(_)) && reason != Reason::Ok {
                    // Known even if the peer never answers.
                    assert_eq!(session.failing(), Some(reason));
                }
                step
            }
            end => return end,
        };
    }
}

pub fn failure(step: Step) -> Reason {
    match step {
        Step::Failure { packet, reason, .. } => {
            assert_eq!((packet[0], packet.len()), (4, 4));
            reason
        }
        _ => panic!("expected a failure"),
    }
}
