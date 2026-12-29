//! EAP over RADIUS (RFC 3579): keeps conversations between requests.

mod sessions;

use std::{sync::Arc, time::Instant};

use secrecy::ExposeSecret;
use tracing::Span;
use ulna_auth::{
    Decision, Method, Outcome, PasswordAuthenticator, Reason, ReplyAttributes, StoreError,
    carries_password, check_device, claimed_device,
};
use ulna_eap::{MethodConfig, Session, Stage, Step};
use ulna_proto::{AttributeType, Attributes, MAX_VALUE_LEN, Packet, encrypt_mppe_keys};
use ulna_telemetry::{metrics::Metrics, trace::TraceParent};

use self::sessions::{Sessions, State, Stored};
use crate::{clients::Client, config::Config, pipeline::name_step};

/// RFC 3579 section 2.2: "Invalid EAP Packet (Ignored)".
const INVALID_EAP_PACKET_IGNORED: u32 = 202;
/// RFC 3579 section 2.4: the IEEE 802.1X header.
const EAPOL_HEADER: usize = 4;

pub struct EapHandler {
    sessions: Sessions,
    passwords: Arc<PasswordAuthenticator>,
}

/// The decision, and when the authentication began.
pub type Answer = (Decision, Instant);

#[derive(Debug, thiserror::Error)]
pub enum EapError {
    #[error("too many EAP conversations")]
    Full,
    #[error("no random numbers: {0}")]
    Random(getrandom::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl EapHandler {
    #[must_use]
    pub fn new(metrics: Metrics, passwords: Arc<PasswordAuthenticator>) -> Self {
        Self {
            sessions: Sessions::new(metrics),
            passwords,
        }
    }

    /// The trace that a request continues, if its State is known.
    pub fn trace_of(&self, attributes: &Attributes<'_>) -> Option<TraceParent> {
        self.sessions.trace_of(&state_of(attributes)?)
    }

    pub async fn handle(
        &self,
        config: &Config,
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
        if carries_password(attributes) {
            return Ok((refuse(&message, Reason::AmbiguousCredentials), received));
        }

        let (mut stored, step) = if attributes.contains(AttributeType::STATE) {
            // Removed: each State is good for one response.
            let Some(mut stored) =
                state_of(attributes).and_then(|s| self.sessions.take(&s, client))
            else {
                return Ok((refuse(&message, Reason::UnknownSession), received));
            };
            let step = stored.session.respond(&message);
            (stored, step)
        } else {
            let device = if client.mac_authentication {
                claimed_device(attributes)
            } else {
                None
            };
            let device = match device.transpose() {
                Ok(device) => device,
                Err(reason) => {
                    let mut decision = refuse(&message, reason);
                    decision.method = Method::MacEapMd5;
                    return Ok((decision, received));
                }
            };
            let devices_only;
            let session_config = match (&config.eap, device) {
                (_, Some(_)) => {
                    devices_only = ulna_eap::Config {
                        methods: vec![MethodConfig::md5()],
                        fragment_size: MAX_VALUE_LEN,
                    };
                    &devices_only
                }
                (Some(eap), None) => &eap.session,
                (None, None) => {
                    return Ok((refuse(&message, Reason::UnsupportedMethod), received));
                }
            };
            let (session, step) = Session::start(session_config, &message, mtu_of(attributes));
            let stored = Stored {
                session,
                client: Arc::clone(client),
                started: received,
                last_request: received,
                trace: TraceParent::of(span),
                device,
                vlan: None,
            };
            (stored, step)
        };

        let started = stored.started;
        stored.last_request = received;
        let step = match step {
            Step::Authenticate(login) => {
                let checked = match stored.device {
                    Some(device) => check_device(&config.directory, device, &login).await?,
                    None => self.passwords.check(&config.directory, &login).await?,
                };
                stored.vlan = checked.vlan;
                stored.session.authenticated(checked.verdict)
            }
            step => step,
        };
        let method = stored.method();
        let stage = stored.session.stage();
        // The peer may still refuse the method that it is offered now.
        let about = if stage == Stage::Identity {
            Method::Eap
        } else {
            method
        };
        name_step(about, stage.as_str());
        let vlan = stored.vlan;
        let decision = match step {
            Step::Request(request) => self.challenge(stored, &request, false)?,
            Step::Repeat(request) => self.challenge(stored, &request, true)?,
            Step::Authenticate(_) => Decision::reject(method, Reason::UnsupportedMethod),
            Step::Success {
                packet: eap,
                msk,
                identity,
            } => {
                let mut reply = eap_message(&eap);
                if let Some(msk) = msk {
                    let mut salt = [0; 2];
                    getrandom::fill(&mut salt).map_err(EapError::Random)?;
                    let secret = client.secret.expose_secret();
                    let (receive, send) = msk.split_at(32);
                    let request = &packet.authenticator;
                    for value in encrypt_mppe_keys(receive, send, secret, request, salt) {
                        reply.push((AttributeType::VENDOR_SPECIFIC, value));
                    }
                }
                Decision {
                    outcome: Outcome::Accept(reply),
                    method,
                    reason: Reason::Ok,
                    vlan,
                    identity,
                    detail: None,
                }
            }
            Step::Failure {
                packet: eap,
                reason,
                detail,
                identity,
            } => Decision {
                outcome: Outcome::Reject(eap_message(&eap)),
                method,
                reason,
                vlan: None,
                identity,
                detail,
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
        let method = stored.method();
        let state = self.sessions.insert(stored)?;
        let mut reply = eap_message(request);
        reply.push((AttributeType::STATE, state.to_vec()));
        if invalid {
            let cause = INVALID_EAP_PACKET_IGNORED.to_be_bytes().to_vec();
            reply.push((AttributeType::ERROR_CAUSE, cause));
        }
        Ok(Decision {
            outcome: Outcome::Challenge(reply),
            method,
            reason: Reason::InProgress,
            vlan: None,
            identity: None,
            detail: None,
        })
    }

    /// Forgets conversations whose peer went silent.
    pub fn sweep(&self, now: Instant) {
        self.sessions.sweep(now);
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
    use super::{sessions::IDLE_TIMEOUT, *};
    use rcgen::{CertificateParams, KeyPair};
    use std::time::Duration;
    use ulna_eap::ServerFiles;
    use ulna_proto::RequestBuilder;

    fn config() -> Config {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["radius.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        let method = MethodConfig::ttls(&ServerFiles {
            certificate: certificate.as_bytes(),
            private_key: key.serialize_pem().as_bytes(),
            ocsp_response: None,
        });
        Config::for_test(ulna_eap::Config {
            methods: vec![method.unwrap()],
            fragment_size: 1024,
        })
    }

    fn handler() -> EapHandler {
        EapHandler::new(Metrics::new(), Arc::default())
    }

    fn client(name: &str, secret: &str) -> Arc<Client> {
        Arc::new(Client {
            name: name.into(),
            secret: secret.as_bytes().to_vec().into(),
            require_message_authenticator: true,
            mac_authentication: false,
            status_server: true,
        })
    }

    async fn send(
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
            .handle(&config(), client, &packet, &attributes, now, &Span::none())
            .await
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

    #[tokio::test]
    async fn a_state_works_once_and_only_for_its_client() {
        let handler = handler();
        let now = Instant::now();
        let ap = client("ap", "secret");
        let first = state(
            &send(
                &handler,
                &ap,
                &[(AttributeType::EAP_MESSAGE, IDENTITY)],
                now,
            )
            .await,
        );
        // Wrong identifier: harmless, so the request is repeated.
        let next: [(AttributeType, &[u8]); 2] = [
            (AttributeType::STATE, &first),
            (AttributeType::EAP_MESSAGE, IDENTITY),
        ];
        for other in [client("other", "secret"), client("ap", "changed")] {
            assert_eq!(
                send(&handler, &other, &next, now).await.reason,
                Reason::UnknownSession
            );
        }
        // As if the clients had been read again meanwhile.
        let ap = client("ap", "secret");
        let repeated = send(&handler, &ap, &next, now).await;
        assert_ne!(state(&repeated), first);
        let Outcome::Challenge(reply) = repeated.outcome else {
            panic!()
        };
        assert!(reply.contains(&(AttributeType::ERROR_CAUSE, vec![0, 0, 0, 202])));
        assert_eq!(
            send(&handler, &ap, &next, now).await.reason,
            Reason::UnknownSession
        );
    }

    #[tokio::test]
    async fn silent_conversations_expire() {
        let handler = handler();
        let now = Instant::now();
        let ap = client("ap", "secret");
        send(
            &handler,
            &ap,
            &[(AttributeType::EAP_MESSAGE, IDENTITY)],
            now,
        )
        .await;
        handler.sweep(now + IDLE_TIMEOUT - Duration::from_millis(1));
        assert_eq!(handler.sessions.len(), 1);
        handler.sweep(now + IDLE_TIMEOUT);
        assert!(handler.sessions.len() == 0);
    }

    #[tokio::test]
    async fn eap_cannot_be_mixed_with_a_password() {
        let handler = handler();
        let mixed: [(AttributeType, &[u8]); 2] = [
            (AttributeType::EAP_MESSAGE, IDENTITY),
            (AttributeType::USER_PASSWORD, &[0; 16]),
        ];
        let decision = send(&handler, &client("ap", "secret"), &mixed, Instant::now()).await;
        assert_eq!(decision.reason, Reason::AmbiguousCredentials);
        assert!(matches!(decision.outcome, Outcome::Reject(r) if r[0].1 == [4, 0, 0, 4]));
    }
}
