//! The switch or access point: carries EAP between a peer and the server.

use std::time::Duration;

use tokio::time::timeout;
use ulna_proto::{AttributeType, Code, Packet, RequestBuilder, verify_response};

use crate::{Result, peer::Peer, transport::Transport};

/// A login that takes longer has failed. Nothing is sent again.
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ROUNDS: usize = 30;
const EAP_SUCCESS: u8 = 3;

pub struct Nas {
    transport: Transport,
    secret: Vec<u8>,
    identifier: u8,
}

impl Nas {
    pub fn new(transport: Transport, secret: &str) -> Self {
        Self {
            transport,
            secret: secret.into(),
            identifier: 0,
        }
    }

    /// Runs one login to its end, which must be an Access-Accept.
    pub async fn log_in(&mut self, peer: &mut dyn Peer) -> Result<()> {
        let mut message = peer.identity();
        let mut state = Vec::new();
        for _ in 0..MAX_ROUNDS {
            let (code, request, next) = self.exchange(&message, &state).await?;
            match code {
                Code::ACCESS_CHALLENGE => message = peer.answer(&request)?,
                Code::ACCESS_ACCEPT if request.first() == Some(&EAP_SUCCESS) => return Ok(()),
                other => return Err(format!("the login ended with code {}", other.0).into()),
            }
            state = next;
        }
        Err("the login never ended".into())
    }

    /// Returns the code, the EAP packet and the State of the reply.
    async fn exchange(&mut self, eap: &[u8], state: &[u8]) -> Result<(Code, Vec<u8>, Vec<u8>)> {
        let mut authenticator = [0; 16];
        getrandom::fill(&mut authenticator)?;
        self.identifier = self.identifier.wrapping_add(1);
        let mut request = RequestBuilder::new(self.identifier, authenticator);
        request.attribute(AttributeType::USER_NAME, b"anonymous")?;
        request.attribute(AttributeType::NAS_IDENTIFIER, b"bench")?;
        if !state.is_empty() {
            request.attribute(AttributeType::STATE, state)?;
        }
        for part in eap.chunks(ulna_proto::MAX_VALUE_LEN) {
            request.attribute(AttributeType::EAP_MESSAGE, part)?;
        }
        let request = request.finish(&self.secret);
        self.transport.send(&request).await?;
        loop {
            let packet = timeout(TIMEOUT, self.transport.receive()).await??;
            let reply = Packet::parse(&packet)?;
            // One that came too late.
            if reply.identifier != self.identifier {
                continue;
            }
            let _ = verify_response(&reply, &authenticator, &self.secret)?;
            let attributes = reply.attributes()?;
            let eap: Vec<_> = attributes.all(AttributeType::EAP_MESSAGE).collect();
            let state = attributes.first(AttributeType::STATE).unwrap_or_default();
            return Ok((reply.code, eap.concat(), state.to_vec()));
        }
    }
}
