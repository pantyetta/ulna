//! From a received datagram to its reply (design 0002).

mod accounting;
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
    authentication: Lane,
    accounting: Lane,
    status: Status,
    /// Shared with EAP, so that the limit on hashing covers both.
    authenticator: Arc<PasswordAuthenticator>,
    pub(crate) eap: EapHandler,
    /// Requests being processed; waited for at shutdown.
    pub tasks: TaskTracker,
}

/// What requests take up while they are processed. Each kind has its own, so
/// that neither gets in the way of the other.
struct Lane {
    dedup: Dedup,
    limiter: Limiter,
}

impl Lane {
    fn new(metrics: &Metrics) -> Self {
        Self {
            dedup: Dedup::new(MAX_REMEMBERED_REQUESTS),
            limiter: Limiter::new(metrics.clone()),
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
            authentication: Lane::new(&metrics),
            accounting: Lane::new(&metrics),
            status: Status::new(health),
            eap: EapHandler::new(metrics.clone(), Arc::clone(&authenticator)),
            metrics,
            authenticator,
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
        let request = Request {
            datagram: datagram.to_vec(),
            received,
            config,
            client: Arc::clone(&client),
            socket: Arc::clone(socket),
            peer,
        };
        // No span either: they come all the time and would bury the others.
        if let Ok(packet) = Packet::parse(datagram)
            && packet.code == Code::STATUS_SERVER
        {
            let code = match request.config.accounting_on(listener) {
                Some(_) => Code::ACCOUNTING_RESPONSE,
                None => Code::ACCESS_ACCEPT,
            };
            self.answer_status(&packet, code, &request);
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
            radius.accounting.status = field::Empty,
            radius.accounting.session_id = field::Empty,
            user.name = field::Empty,
        );
        if let Some(trace) = &trace {
            trace.adopt(&span);
        }
        let _entered = span.entered();
        if let Err(reason) = self.admit(request, listener, trace.is_some()) {
            self.discard(&client, reason);
        }
    }

    fn answer_status(&self, packet: &Packet<'_>, code: Code, request: &Request) {
        let (client, received) = (&request.client, request.received);
        self.metrics.request(&client.name, code_name(packet.code));
        let source = request.peer.address.ip();
        let answer = (self.status).answer(packet, code, &request.config, client, source, received);
        let reply = match answer {
            Ok(reply) => reply,
            Err(reason) => return self.discard(client, reason),
        };
        let method = "status_server";
        (self.metrics).response(&client.name, code_name(code), method, received.elapsed());
        let (socket, peer) = (Arc::clone(&request.socket), request.peer);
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
        if let Some(settings) = request.config.accounting_on(listener) {
            if packet.code != Code::ACCOUNTING_REQUEST {
                return Err(Discard::UnsupportedCode);
            }
            accounting::verify(&packet, client)?;
            let max = settings.max_inflight.get();
            return self.start(request, listener, &self.accounting, max, false);
        }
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
        let max = request.config.server.max_inflight.get();
        self.start(request, listener, &self.authentication, max, continues)
    }

    /// Starts processing a verified request, unless that was done before.
    fn start(
        self: &Arc<Self>,
        request: Request,
        listener: SocketAddr,
        lane: &Lane,
        max: usize,
        continues: bool,
    ) -> Result<(), Discard> {
        let client = &request.client;
        let packet = Packet::parse(&request.datagram).map_err(|_| Discard::MalformedPacket)?;
        let is_accounting = packet.code == Code::ACCOUNTING_REQUEST;
        let key = Key {
            listener,
            peer: request.peer.address,
            identifier: packet.identifier,
        };
        let ticket = match lane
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
        let slot = lane
            .limiter
            .acquire(max, continues)
            .ok_or(Discard::Overloaded)?;

        let pipeline = Arc::clone(self);
        self.tasks.spawn(
            async move {
                let result = if is_accounting {
                    pipeline.record_and_reply(&request, ticket).await
                } else {
                    pipeline.authenticate_and_reply(&request, ticket).await
                };
                if let Err(reason) = result {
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
