//! From a received datagram to its reply (design 0002).

mod authentication;
mod dedup;
mod discard;
mod limiter;
mod reply;
mod status;

use std::{net::SocketAddr, sync::Arc, time::Instant};

use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, field};
use ulna_auth::PasswordAuthenticator;
use ulna_proto::{Code, Packet};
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
    eap::EapHandler,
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
            Ok(attributes) => authentication::verify(&packet, &attributes, client)?,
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
                if let Err(reason) = pipeline.authenticate_and_reply(&request, ticket).await {
                    pipeline.discard(&request.client, reason);
                }
                drop(slot);
            }
            .in_current_span(),
        );
        Ok(())
    }

    /// Sends the reply, and remembers it for retransmissions of the request.
    async fn reply(
        &self,
        request: &Request,
        ticket: Ticket,
        code: Code,
        reply: Vec<u8>,
        method: &'static str,
    ) -> Result<(), Discard> {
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
