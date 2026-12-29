//! EAP over RADIUS (RFC 3579): keeps conversations between requests.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use secrecy::ExposeSecret;
use tracing::Span;
use ulna_auth::{Decision, Method, Outcome, Reason, ReplyAttributes};
use ulna_eap::{FailureReason, Session, Step};
use ulna_proto::{AttributeType, Attributes, MAX_VALUE_LEN, Packet, encrypt_msk};
use ulna_telemetry::{metrics::Metrics, names, trace::TraceParent};

use crate::config::{Client, Eap};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 10_000;
/// RFC 3579 section 2.2: "Invalid EAP Packet (Ignored)".
const INVALID_EAP_PACKET_IGNORED: u32 = 202;
/// RFC 3579 section 2.4: the IEEE 802.1X header.
const EAPOL_HEADER: usize = 4;

type State = [u8; 16];

pub struct EapHandler {
    sessions: Mutex<HashMap<State, Stored>>,
    metrics: Metrics,
}

struct Stored {
    session: Session,
    client: Arc<Client>,
    started: Instant,
    last_request: Instant,
    trace: TraceParent,
}

/// The decision, and when the authentication began.
pub type Answer = (Decision, Instant);

#[derive(Debug, thiserror::Error)]
pub enum EapError {
    #[error("too many EAP conversations")]
    Full,
    #[error("no random numbers: {0}")]
    Random(getrandom::Error),
}

impl EapHandler {
    #[must_use]
    pub fn new(metrics: Metrics) -> Self {
        Self {
            sessions: Mutex::default(),
            metrics,
        }
    }

    /// The trace that a request continues, if its State is known.
    pub fn trace_of(&self, attributes: &Attributes<'_>) -> Option<TraceParent> {
        let state = state_of(attributes)?;
        Some(self.lock().get(&state)?.trace.clone())
    }

    pub fn handle(
        &self,
        config: Option<&Eap>,
        client: &Arc<Client>,
        packet: &Packet<'_>,
        attributes: &Attributes<'_>,
        received: Instant,
        span: &Span,
    ) -> Result<Answer, EapError> {
        let message = attributes
            .all(AttributeType::EAP_MESSAGE)
            .collect::<Vec<_>>()
            .concat();
        if attributes.contains(AttributeType::USER_PASSWORD)
            || attributes.contains(AttributeType::CHAP_PASSWORD)
        {
            return Ok((refuse(&message, Reason::AmbiguousCredentials), received));
        }

        let (mut stored, step) = if attributes.contains(AttributeType::STATE) {
            // Removed: each State is good for one response.
            let Some(mut stored) = self.take(attributes, client) else {
                return Ok((refuse(&message, Reason::UnknownSession), received));
            };
            let step = stored.session.respond(&message);
            (stored, step)
        } else {
            let Some(config) = config else {
                return Ok((refuse(&message, Reason::UnsupportedMethod), received));
            };
            let (session, step) = Session::start(&config.session, &message, mtu_of(attributes));
            let stored = Stored {
                session,
                client: Arc::clone(client),
                started: received,
                last_request: received,
                trace: TraceParent::of(span),
            };
            (stored, step)
        };

        let started = stored.started;
        stored.last_request = received;
        let secret = client.secret.expose_secret();
        let decision = match step {
            Step::Request(request) => self.challenge(stored, &request, false)?,
            Step::Repeat(request) => self.challenge(stored, &request, true)?,
            Step::Success {
                packet: eap,
                msk,
                identity,
            } => {
                let mut salt = [0; 2];
                getrandom::fill(&mut salt).map_err(EapError::Random)?;
                let mut reply = eap_message(&eap);
                for value in encrypt_msk(&msk, secret, &packet.authenticator, salt) {
                    reply.push((AttributeType::VENDOR_SPECIFIC, value));
                }
                Decision {
                    outcome: Outcome::Accept(reply),
                    method: Method::EapTls,
                    reason: Reason::Ok,
                    identity,
                    detail: None,
                }
            }
            Step::Failure {
                packet: eap,
                reason,
                detail,
            } => Decision {
                outcome: Outcome::Reject(eap_message(&eap)),
                method: Method::EapTls,
                reason: match reason {
                    FailureReason::InvalidPacket => Reason::InvalidEapPacket,
                    FailureReason::MethodRefused => Reason::MethodRefused,
                    FailureReason::TlsFailed => Reason::TlsFailed,
                    FailureReason::CertificateRejected => Reason::CertificateRejected,
                },
                identity: None,
                detail: Some(detail),
            },
        };
        Ok((decision, started))
    }

    fn challenge(
        &self,
        stored: Stored,
        request: &[u8],
        invalid: bool,
    ) -> Result<Decision, EapError> {
        let mut state = State::default();
        getrandom::fill(&mut state).map_err(EapError::Random)?;
        let mut reply = eap_message(request);
        reply.push((AttributeType::STATE, state.to_vec()));
        if invalid {
            let cause = INVALID_EAP_PACKET_IGNORED.to_be_bytes().to_vec();
            reply.push((AttributeType::ERROR_CAUSE, cause));
        }
        let mut sessions = self.lock();
        if sessions.len() >= MAX_SESSIONS {
            return Err(EapError::Full);
        }
        sessions.insert(state, stored);
        self.metrics.eap_sessions(1);
        Ok(Decision {
            outcome: Outcome::Challenge(reply),
            method: Method::EapTls,
            reason: Reason::InProgress,
            identity: None,
            detail: None,
        })
    }

    /// A conversation belongs to one client and one shared secret.
    fn take(&self, attributes: &Attributes<'_>, client: &Client) -> Option<Stored> {
        let state = state_of(attributes)?;
        let mut sessions = self.lock();
        let stored = sessions.get(&state)?;
        let same = stored.client.name == client.name
            && stored.client.secret.expose_secret() == client.secret.expose_secret();
        if !same {
            return None;
        }
        self.metrics.eap_sessions(-1);
        sessions.remove(&state)
    }

    /// Forgets conversations whose peer went silent, and reports them.
    pub fn sweep(&self, now: Instant) {
        let expired: Vec<_> = self
            .lock()
            .extract_if(|_, s| now.saturating_duration_since(s.last_request) >= IDLE_TIMEOUT)
            .collect();
        for (_, stored) in expired {
            let span = tracing::info_span!(
                names::span::SESSION_EXPIRED,
                radius.client = stored.client.name,
                radius.auth.method = Method::EapTls.as_str(),
            );
            stored.trace.adopt(&span);
            let _entered = span.entered();
            tracing::info!(
                client = stored.client.name,
                method = Method::EapTls.as_str(),
                "authentication abandoned: the peer stopped answering, \
                 perhaps because it does not trust the server certificate"
            );
            self.metrics.eap_sessions(-1);
            let took = stored
                .last_request
                .saturating_duration_since(stored.started);
            self.metrics
                .authentication(Method::EapTls.as_str(), "abandoned", took);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<State, Stored>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn state_of(attributes: &Attributes<'_>) -> Option<State> {
    attributes.first(AttributeType::STATE)?.try_into().ok()
}

fn mtu_of(attributes: &Attributes<'_>) -> Option<usize> {
    let value: [u8; 4] = attributes
        .first(AttributeType::FRAMED_MTU)?
        .try_into()
        .ok()?;
    Some((u32::from_be_bytes(value) as usize).saturating_sub(EAPOL_HEADER))
}

/// Splits an EAP packet over as many attributes as it needs.
fn eap_message(packet: &[u8]) -> ReplyAttributes {
    packet
        .chunks(MAX_VALUE_LEN)
        .map(|part| (AttributeType::EAP_MESSAGE, part.to_vec()))
        .collect()
}

/// A reject outside any conversation, still with an EAP-Failure inside.
fn refuse(message: &[u8], reason: Reason) -> Decision {
    const FAILURE: u8 = 4;
    let identifier = message.get(1).copied().unwrap_or(0);
    let mut decision = Decision::reject(Method::Eap, reason);
    decision.outcome = Outcome::Reject(eap_message(&[FAILURE, identifier, 0, 4]));
    decision
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use ulna_eap::{TlsConfig, TlsFiles};
    use ulna_proto::RequestBuilder;

    fn config() -> Eap {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["radius.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        let tls = TlsConfig::new(TlsFiles {
            certificate: certificate.as_bytes(),
            private_key: key.serialize_pem().as_bytes(),
            client_ca: certificate.as_bytes(),
            ..Default::default()
        })
        .unwrap();
        Eap::for_test(ulna_eap::Config {
            tls,
            fragment_size: 1024,
        })
    }

    fn client(name: &str, secret: &str) -> Arc<Client> {
        Arc::new(Client {
            name: name.into(),
            network: "127.0.0.1/32".parse().unwrap(),
            secret: secret.as_bytes().to_vec().into(),
            require_message_authenticator: true,
        })
    }

    fn send(
        handler: &EapHandler,
        client: &Arc<Client>,
        attributes: &[(AttributeType, &[u8])],
        now: Instant,
    ) -> Decision {
        let mut b = RequestBuilder::new(1, [1; 16]);
        for (kind, value) in attributes {
            b.attribute(*kind, value).unwrap();
        }
        let bytes = b.finish(b"secret");
        let packet = Packet::parse(&bytes).unwrap();
        let attributes = packet.attributes().unwrap();
        handler
            .handle(
                Some(&config()),
                client,
                &packet,
                &attributes,
                now,
                &Span::none(),
            )
            .unwrap()
            .0
    }

    const IDENTITY: &[u8] = &[2, 0, 0, 6, 1, b'x'];

    fn state(decision: &Decision) -> Vec<u8> {
        let Outcome::Challenge(reply) = &decision.outcome else {
            panic!("expected a challenge, got {:?}", decision.reason)
        };
        let state = reply.iter().find(|(kind, _)| *kind == AttributeType::STATE);
        state.unwrap().1.clone()
    }

    #[test]
    fn a_state_works_once_and_only_for_its_client() {
        let handler = EapHandler::new(Metrics::new());
        let now = Instant::now();
        let ap = client("ap", "secret");
        let first = state(&send(
            &handler,
            &ap,
            &[(AttributeType::EAP_MESSAGE, IDENTITY)],
            now,
        ));
        // Wrong identifier: harmless, so the request is repeated.
        let next: [(AttributeType, &[u8]); 2] = [
            (AttributeType::STATE, &first),
            (AttributeType::EAP_MESSAGE, IDENTITY),
        ];
        for other in [client("other", "secret"), client("ap", "changed")] {
            assert_eq!(
                send(&handler, &other, &next, now).reason,
                Reason::UnknownSession
            );
        }
        let repeated = send(&handler, &ap, &next, now);
        assert_ne!(state(&repeated), first);
        let Outcome::Challenge(reply) = repeated.outcome else {
            panic!()
        };
        assert!(reply.contains(&(AttributeType::ERROR_CAUSE, vec![0, 0, 0, 202])));
        assert_eq!(
            send(&handler, &ap, &next, now).reason,
            Reason::UnknownSession
        );
    }

    #[test]
    fn silent_conversations_expire() {
        let handler = EapHandler::new(Metrics::new());
        let now = Instant::now();
        let ap = client("ap", "secret");
        send(
            &handler,
            &ap,
            &[(AttributeType::EAP_MESSAGE, IDENTITY)],
            now,
        );
        handler.sweep(now + IDLE_TIMEOUT - Duration::from_millis(1));
        assert_eq!(handler.lock().len(), 1);
        handler.sweep(now + IDLE_TIMEOUT);
        assert!(handler.lock().is_empty());
    }

    #[test]
    fn eap_cannot_be_mixed_with_a_password() {
        let handler = EapHandler::new(Metrics::new());
        let mixed: [(AttributeType, &[u8]); 2] = [
            (AttributeType::EAP_MESSAGE, IDENTITY),
            (AttributeType::USER_PASSWORD, &[0; 16]),
        ];
        let decision = send(&handler, &client("ap", "secret"), &mixed, Instant::now());
        assert_eq!(decision.reason, Reason::AmbiguousCredentials);
        assert!(matches!(decision.outcome, Outcome::Reject(r) if r[0].1 == [4, 0, 0, 4]));
    }
}
