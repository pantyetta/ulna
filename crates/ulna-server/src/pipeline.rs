//! From a received datagram to its reply (design 0002).

mod dedup;
mod discard;
mod limiter;
mod reply;
mod status;

use std::{net::SocketAddr, sync::Arc, time::Instant};

use secrecy::ExposeSecret;
use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, field};
use ulna_auth::{
    AccessRequest, AuthError, Decision, Method, Outcome, PasswordAuthenticator, Reason, StoreError,
    authenticate_device, claimed_device,
};
use ulna_proto::{AttributeType, Attributes, Code, MessageAuthenticator, Packet};
use ulna_telemetry::{metrics::Metrics, names};

use self::{
    dedup::{Dedup, Key, Lookup, Ticket},
    discard::Discard,
    limiter::Limiter,
    status::Status,
};
use crate::{
    clients::{Client, StoredClients, find},
    config::{Config, SharedConfig},
    eap::{Answer, EapError, EapHandler},
    health::Health,
    listener::socket::{Peer, Socket},
};

const MAX_REMEMBERED_REQUESTS: usize = 200_000;

pub struct Pipeline {
    config: SharedConfig,
    stored_clients: Arc<StoredClients>,
    metrics: Metrics,
    dedup: Dedup,
    limiter: Limiter,
    status: Status,
    /// Shared with EAP, so that the limit on hashing covers both.
    authenticator: Arc<PasswordAuthenticator>,
    pub(crate) eap: EapHandler,
    /// Requests being processed; waited for at shutdown.
    pub tasks: TaskTracker,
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
    pub fn new(
        config: SharedConfig,
        stored_clients: Arc<StoredClients>,
        health: Arc<Health>,
        metrics: Metrics,
    ) -> Self {
        let authenticator = Arc::new(PasswordAuthenticator::new());
        Self {
            config,
            stored_clients,
            limiter: Limiter::new(metrics.clone()),
            status: Status::new(health),
            eap: EapHandler::new(metrics.clone(), Arc::clone(&authenticator)),
            metrics,
            authenticator,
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
        let tables = [&config.clients, &*self.stored_clients.table()];
        let Some(client) = find(tables, peer.address.ip()) else {
            // No span: anyone can send these.
            let reason = Discard::UnknownClient.as_str();
            tracing::debug!(peer = %peer.address, reason, "discarded");
            self.metrics.discard("unknown", reason);
            return;
        };
        // No span either: they come all the time and would bury the others.
        if let Ok(packet) = Packet::parse(datagram)
            && packet.code == Code::STATUS_SERVER
        {
            self.answer_status(&packet, &config, &client, socket, peer, received);
            return;
        }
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
            // Signed, because unsigned numbers arrive as text.
            network.peer.port = i64::from(peer.address.port()),
            radius.request.code = field::Empty,
            radius.response.code = field::Empty,
            radius.discard.reason = field::Empty,
            radius.duplicate = field::Empty,
            radius.auth.method = field::Empty,
            radius.auth.result = field::Empty,
            radius.auth.reason = field::Empty,
            radius.auth.vlan = field::Empty,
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

    fn answer_status(
        &self,
        packet: &Packet<'_>,
        config: &Config,
        client: &Client,
        socket: &Arc<Socket>,
        peer: Peer,
        received: Instant,
    ) {
        self.metrics.request(&client.name, code_name(packet.code));
        let source = peer.address.ip();
        let reply = match self.status.answer(packet, config, client, source, received) {
            Ok(reply) => reply,
            Err(reason) => return self.discard(client, reason),
        };
        let code = code_name(Code::ACCESS_ACCEPT);
        let method = "status_server";
        (self.metrics).response(&client.name, code, method, received.elapsed());
        let socket = Arc::clone(socket);
        self.tasks.spawn(async move {
            if let Err(error) = socket.send(&reply, &peer).await {
                tracing::warn!(%error, "cannot send a reply");
            }
        });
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
        let mut outcome = decision.outcome;
        if let (Outcome::Accept(attributes), Some(vlan)) = (&mut outcome, decision.vlan) {
            attributes.extend(vlan.attributes());
        }
        let (code, reply) = reply::build(&packet, outcome, request.client.secret.expose_secret())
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
                    &request.config,
                    &request.client,
                    packet,
                    &attributes,
                    request.received,
                    request_span,
                )
                .await
                .map_err(|error| {
                    tracing::error!(%error, "cannot continue EAP, not answering");
                    match error {
                        EapError::Full => Discard::Overloaded,
                        EapError::Random(_) => Discard::InternalError,
                        EapError::Store(_) => Discard::UserStoreFailed,
                    }
                });
        }
        let access = AccessRequest {
            attributes,
            authenticator: &packet.authenticator,
            secret: request.client.secret.expose_secret(),
        };
        if request.client.mac_authentication
            && let Some(claimed) = claimed_device(&access.attributes)
        {
            let decision = authenticate_device(&request.config.directory, claimed, &access)
                .await
                .map_err(|error| store_failed(&error))?;
            return Ok((decision, request.received));
        }
        self.authenticator
            .authenticate(&request.config.directory, &access)
            .await
            .map(|decision| (decision, request.received))
            .map_err(|error| match error {
                AuthError::Store(error) => store_failed(&error),
                AuthError::Random(_) => {
                    tracing::error!(%error, "cannot authenticate, not answering");
                    Discard::InternalError
                }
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
        // The one from inside EAP beats User-Name, which is often anonymous.
        let user = match &decision.identity {
            Some(identity) => user.map(|_| identity.clone()),
            None => user,
        };
        let detail = decision.detail.as_deref();
        let vlan = decision.vlan.map(field::display);
        if let Some(vlan) = &vlan {
            span.record("radius.auth.vlan", vlan);
        }
        let took = started.elapsed();
        span.record("radius.auth.duration_ms", took.as_millis() as i64);
        if let Some(user) = &user {
            span.record("user.name", user);
        }
        tracing::info!(
            client = request.client.name,
            method,
            result,
            reason,
            user,
            vlan,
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

fn store_failed(error: &StoreError) -> Discard {
    tracing::error!(%error, "cannot check the user, not answering");
    Discard::UserStoreFailed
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
