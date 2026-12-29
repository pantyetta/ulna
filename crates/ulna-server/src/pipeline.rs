//! From a received datagram to its reply (design 0002).

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use secrecy::ExposeSecret;
use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, field};
use ulna_auth::{AccessRequest, Decision, Method, Outcome, PasswordAuthenticator, Reason};
use ulna_proto::{
    AttributeType, Attributes, BuildError, Code, MessageAuthenticator, Packet, ResponseBuilder,
};
use ulna_telemetry::{metrics::Metrics, names};

use crate::{
    config::{Client, Config},
    dedup::{Dedup, Key, Lookup, Ticket},
    eap::{Answer, EapError, EapHandler},
    reload::SharedConfig,
    socket::{Peer, Socket},
};

const MAX_REMEMBERED_REQUESTS: usize = 200_000;

pub struct Pipeline {
    config: SharedConfig,
    metrics: Metrics,
    dedup: Dedup,
    limiter: Limiter,
    authenticator: PasswordAuthenticator,
    pub(crate) eap: EapHandler,
    /// Requests being processed; waited for at shutdown.
    pub tasks: TaskTracker,
}

/// Why a packet got no reply. The value is a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Discard {
    UnknownClient,
    MalformedPacket,
    UnsupportedCode,
    MalformedAttributes,
    MissingMessageAuthenticator,
    InvalidMessageAuthenticator,
    Overloaded,
    Superseded,
    ReplyTooLong,
    SendFailed,
    UserStoreFailed,
    InternalError,
}

impl Discard {
    const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownClient => "unknown_client",
            Self::MalformedPacket => "malformed_packet",
            Self::UnsupportedCode => "unsupported_code",
            Self::MalformedAttributes => "malformed_attributes",
            Self::MissingMessageAuthenticator => "missing_message_authenticator",
            Self::InvalidMessageAuthenticator => "invalid_message_authenticator",
            Self::Overloaded => "overloaded",
            Self::Superseded => "superseded",
            Self::ReplyTooLong => "reply_too_long",
            Self::SendFailed => "send_failed",
            Self::UserStoreFailed => "user_store_failed",
            Self::InternalError => "internal_error",
        }
    }
}

/// A request on its way to a reply.
struct Request {
    datagram: Vec<u8>,
    received: Instant,
    config: Arc<Config>,
    client: Arc<Client>,
    socket: Arc<Socket>,
    peer: Peer,
}

impl Pipeline {
    #[must_use]
    pub fn new(config: SharedConfig, metrics: Metrics) -> Self {
        Self {
            config,
            limiter: Limiter {
                inflight: Arc::default(),
                metrics: metrics.clone(),
            },
            eap: EapHandler::new(metrics.clone()),
            metrics,
            authenticator: PasswordAuthenticator::new(),
            dedup: Dedup::new(MAX_REMEMBERED_REQUESTS),
            tasks: TaskTracker::new(),
        }
    }

    /// Handles one datagram. Never waits: authentication runs in its own task.
    pub fn receive(
        self: &Arc<Self>,
        socket: &Arc<Socket>,
        listener: SocketAddr,
        datagram: &[u8],
        peer: Peer,
    ) {
        let received = Instant::now();
        // One snapshot for the whole request, whatever is reloaded meanwhile.
        let config = self.config.load_full();
        let Some(client) = config.client_for(peer.address.ip()).cloned() else {
            // No span: anyone can send these.
            let reason = Discard::UnknownClient.as_str();
            tracing::debug!(peer = %peer.address, reason, "discarded");
            self.metrics.discard("unknown", reason);
            return;
        };
        // A known State continues a trace. It is not verified yet, but it cannot
        // be guessed, and nothing else is done with it here.
        let trace = Packet::parse(datagram)
            .ok()
            .and_then(|p| p.attributes().ok())
            .and_then(|a| self.eap.trace_of(&a));
        let span = tracing::info_span!(
            names::span::REQUEST,
            otel.kind = "server",
            radius.client = client.name,
            network.peer.address = %peer.address.ip(),
            network.peer.port = peer.address.port(),
            radius.request.code = field::Empty,
            radius.response.code = field::Empty,
            radius.discard.reason = field::Empty,
            radius.duplicate = field::Empty,
            radius.auth.method = field::Empty,
            radius.auth.result = field::Empty,
            radius.auth.reason = field::Empty,
            radius.auth.duration_ms = field::Empty,
            user.name = field::Empty,
        );
        if let Some(trace) = &trace {
            trace.adopt(&span);
        }
        let _entered = span.entered();
        let request = Request {
            datagram: datagram.to_vec(),
            received,
            config,
            client: Arc::clone(&client),
            socket: Arc::clone(socket),
            peer,
        };
        if let Err(reason) = self.admit(request, listener, trace.is_some()) {
            self.discard(&client, reason);
        }
    }

    /// Verifies a request and starts processing it.
    fn admit(
        self: &Arc<Self>,
        request: Request,
        listener: SocketAddr,
        continues: bool,
    ) -> Result<(), Discard> {
        let client = &request.client;
        let packet = Packet::parse(&request.datagram).map_err(|_| Discard::MalformedPacket)?;
        let code = code_name(packet.code);
        Span::current().record("radius.request.code", code);
        self.metrics.request(&client.name, code);
        if packet.code != Code::ACCESS_REQUEST {
            return Err(Discard::UnsupportedCode);
        }

        match packet.attributes() {
            Ok(attributes) => verify(&packet, &attributes, client)?,
            // RFC 2865 section 5 asks for a reject. That would answer forged
            // packets, so only clients without integrity protection get one.
            Err(_) if client.require_message_authenticator => {
                return Err(Discard::MalformedAttributes);
            }
            Err(_) => {}
        }

        let key = Key {
            listener,
            peer: request.peer.address,
            identifier: packet.identifier,
        };
        let ticket = match self
            .dedup
            .begin(key, &packet.authenticator, request.received)
        {
            Lookup::New(ticket) => ticket,
            Lookup::InProgress => {
                self.duplicate(client, "discarded");
                return Ok(());
            }
            Lookup::Answered(reply) => {
                self.duplicate(client, "resent");
                self.tasks.spawn(async move {
                    if let Err(error) = request.socket.send(&reply, &request.peer).await {
                        tracing::warn!(%error, "cannot resend a reply");
                    }
                });
                return Ok(());
            }
            Lookup::Full => return Err(Discard::Overloaded),
        };
        let slot = self
            .limiter
            .acquire(request.config.server.max_inflight.get(), continues)
            .ok_or(Discard::Overloaded)?;

        let pipeline = Arc::clone(self);
        self.tasks.spawn(
            async move {
                if let Err(reason) = pipeline.process(&request, ticket).await {
                    pipeline.discard(&request.client, reason);
                }
                drop(slot);
            }
            .in_current_span(),
        );
        Ok(())
    }

    async fn process(&self, request: &Request, ticket: Ticket) -> Result<(), Discard> {
        let packet = Packet::parse(&request.datagram).map_err(|_| Discard::MalformedPacket)?;
        let (decision, started) = self
            .authenticate(&packet, request, &Span::current())
            .instrument(tracing::info_span!("authenticate"))
            .await?;
        let method = decision.method.as_str();
        self.record_decision(&packet, request, &decision, started);
        let outcome = decision.outcome;
        let (code, reply) = build_reply(&packet, outcome, request.client.secret.expose_secret())
            .map_err(|_| Discard::ReplyTooLong)?;
        let reply: Arc<[u8]> = reply.into();
        if !ticket.answer(Arc::clone(&reply), Instant::now()) {
            return Err(Discard::Superseded);
        }
        request
            .socket
            .send(&reply, &request.peer)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "cannot send a reply");
                Discard::SendFailed
            })?;
        let code = code_name(code);
        Span::current().record("radius.response.code", code);
        self.metrics.response(
            &request.client.name,
            code,
            method,
            request.received.elapsed(),
        );
        Ok(())
    }

    /// Also returns when the authentication began.
    async fn authenticate(
        &self,
        packet: &Packet<'_>,
        request: &Request,
        request_span: &Span,
    ) -> Result<Answer, Discard> {
        let Ok(attributes) = packet.attributes() else {
            let decision = Decision::reject(Method::None, Reason::MalformedCredentials);
            return Ok((decision, request.received));
        };
        if attributes.contains(AttributeType::EAP_MESSAGE) {
            return self
                .eap
                .handle(
                    request.config.eap.as_ref(),
                    &request.client,
                    packet,
                    &attributes,
                    request.received,
                    request_span,
                )
                .map_err(|error| {
                    tracing::error!(%error, "cannot continue EAP, not answering");
                    match error {
                        EapError::Full => Discard::Overloaded,
                        EapError::Random(_) => Discard::InternalError,
                    }
                });
        }
        let access = AccessRequest {
            attributes,
            authenticator: &packet.authenticator,
            secret: request.client.secret.expose_secret(),
        };
        self.authenticator
            .authenticate(&request.config.users, &access)
            .await
            .map(|decision| (decision, request.received))
            .map_err(|error| {
                tracing::error!(%error, "cannot check the user, not answering");
                Discard::UserStoreFailed
            })
    }

    fn record_decision(
        &self,
        packet: &Packet<'_>,
        request: &Request,
        decision: &Decision,
        started: Instant,
    ) {
        let result = match decision.outcome {
            Outcome::Accept(_) => "accept",
            Outcome::Reject(_) => "reject",
            Outcome::Challenge(_) => return,
        };
        let method = decision.method.as_str();
        let reason = decision.reason.as_str();
        let span = Span::current();
        span.record("radius.auth.method", method);
        span.record("radius.auth.result", result);
        span.record("radius.auth.reason", reason);
        // Personal data: only on request.
        let user = request
            .config
            .telemetry
            .include_user_name
            .then(|| packet.attributes().ok()?.first(AttributeType::USER_NAME))
            .flatten()
            .map(|name| name.escape_ascii().to_string());
        // A verified identity beats the one the peer claimed.
        let user = match &decision.identity {
            Some(identity) => user.map(|_| identity.clone()),
            None => user,
        };
        let detail = decision.detail.as_deref();
        let took = started.elapsed();
        span.record("radius.auth.duration_ms", took.as_millis() as u64);
        if let Some(user) = &user {
            span.record("user.name", user);
        }
        tracing::info!(
            client = request.client.name,
            method,
            result,
            reason,
            user,
            detail,
            "authentication"
        );
        self.metrics.authentication(method, result, took);
    }

    fn discard(&self, client: &Client, reason: Discard) {
        let reason = reason.as_str();
        Span::current().record("radius.discard.reason", reason);
        tracing::debug!(reason, "discarded");
        self.metrics.discard(&client.name, reason);
    }

    fn duplicate(&self, client: &Client, action: &'static str) {
        Span::current().record("radius.duplicate", action);
        self.metrics.duplicate(&client.name, action);
    }
}

/// Limits how many requests are processed at once.
struct Limiter {
    inflight: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl Limiter {
    /// Ongoing authentications may use every slot, new ones only 90% of them
    /// (RFC 5080 section 2.2.3).
    fn acquire(&self, max: usize, continues: bool) -> Option<Slot> {
        let limit = if continues {
            max
        } else {
            (max - max / 10).max(1)
        };
        self.inflight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        self.metrics.inflight(1);
        Some(Slot {
            inflight: Arc::clone(&self.inflight),
            metrics: self.metrics.clone(),
        })
    }
}

struct Slot {
    inflight: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        self.metrics.inflight(-1);
    }
}

fn verify(
    packet: &Packet<'_>,
    attributes: &Attributes<'_>,
    client: &Client,
) -> Result<(), Discard> {
    match packet.verify_message_authenticator(client.secret.expose_secret()) {
        Ok(MessageAuthenticator::Valid) => Ok(()),
        // RFC 3579 section 3.1: EAP is never accepted without it.
        Ok(MessageAuthenticator::Missing)
            if client.require_message_authenticator
                || attributes.contains(AttributeType::EAP_MESSAGE) =>
        {
            Err(Discard::MissingMessageAuthenticator)
        }
        Ok(MessageAuthenticator::Missing) => Ok(()),
        Err(_) => Err(Discard::InvalidMessageAuthenticator),
    }
}

fn build_reply(
    request: &Packet<'_>,
    outcome: Outcome,
    secret: &[u8],
) -> Result<(Code, Vec<u8>), BuildError> {
    let (code, attributes) = match outcome {
        Outcome::Accept(a) => (Code::ACCESS_ACCEPT, a),
        Outcome::Reject(a) => (Code::ACCESS_REJECT, a),
        Outcome::Challenge(a) => (Code::ACCESS_CHALLENGE, a),
    };
    match encode(request, code, &attributes, secret) {
        Ok(reply) => Ok((code, reply)),
        Err(error) => {
            tracing::error!(%error, "cannot build the reply, rejecting instead");
            encode(request, Code::ACCESS_REJECT, &[], secret).map(|r| (Code::ACCESS_REJECT, r))
        }
    }
}

fn encode(
    request: &Packet<'_>,
    code: Code,
    attributes: &[(AttributeType, Vec<u8>)],
    secret: &[u8],
) -> Result<Vec<u8>, BuildError> {
    let mut reply = ResponseBuilder::new(code, request);
    for (kind, value) in attributes {
        reply.attribute(*kind, value)?;
    }
    // RFC 2865 section 2: unmodified and in order. An empty one is invalid.
    if let Ok(received) = request.attributes() {
        for value in received
            .all(AttributeType::PROXY_STATE)
            .filter(|v| !v.is_empty())
        {
            reply.attribute(AttributeType::PROXY_STATE, value)?;
        }
    }
    Ok(reply.finish(secret))
}

const fn code_name(code: Code) -> &'static str {
    match code {
        Code::ACCESS_REQUEST => "Access-Request",
        Code::ACCESS_ACCEPT => "Access-Accept",
        Code::ACCESS_REJECT => "Access-Reject",
        Code::ACCESS_CHALLENGE => "Access-Challenge",
        Code::ACCOUNTING_REQUEST => "Accounting-Request",
        Code::ACCOUNTING_RESPONSE => "Accounting-Response",
        Code::STATUS_SERVER => "Status-Server",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_reserved_for_ongoing_authentications() {
        let limiter = Limiter {
            inflight: Arc::default(),
            metrics: Metrics::new(),
        };
        let mut slots: Vec<_> = (0..9)
            .map(|_| limiter.acquire(10, false).unwrap())
            .collect();
        assert!(limiter.acquire(10, false).is_none());
        slots.push(limiter.acquire(10, true).unwrap());
        assert!(limiter.acquire(10, true).is_none());
        slots.truncate(8);
        assert!(limiter.acquire(10, false).is_some());
        drop(slots);
        assert!(
            limiter.acquire(1, false).is_some(),
            "a limit of one still admits"
        );
    }
}
