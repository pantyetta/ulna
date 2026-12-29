//! From a received packet to its reply (design 0002).

mod accounting;
mod authentication;
mod dedup;
mod discard;
mod limiter;
mod origin;
mod reply;
mod status;

use std::{net::SocketAddr, sync::Arc, time::Instant};

use secrecy::ExposeSecret;
use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, field};
use ulna_auth::{Method, PasswordAuthenticator};
use ulna_proto::{Code, Packet};
use ulna_telemetry::{metrics::Metrics, names, trace};

use self::{
    dedup::{Dedup, Key, Lookup, Ticket},
    limiter::Limiter,
    origin::Service,
    status::Status,
};
pub use self::{discard::Discard, origin::Origin};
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
    packet: Vec<u8>,
    received: Instant,
    config: Arc<Config>,
    client: Arc<Client>,
    origin: Origin,
}

impl Request {
    /// What the key of the Class attribute comes from: something that others do
    /// not know, unlike the shared secret of RadSec.
    fn class_secret(&self) -> &[u8] {
        match &self.config.radsec {
            Some(radsec) if self.origin.is_radsec() => radsec.private_key.expose_secret(),
            _ => self.client.secret.expose_secret(),
        }
    }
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
    pub fn receive_datagram(
        self: &Arc<Self>,
        socket: &Arc<Socket>,
        listener: SocketAddr,
        datagram: &[u8],
        peer: Peer,
    ) {
        // One snapshot for the whole request, whatever is reloaded meanwhile.
        let config = self.config.load();
        let tables = [&config.clients, &*self.stored_clients.table()];
        let Some(client) = find(tables, peer.address.ip()) else {
            // No span: anyone can send these.
            let reason = Discard::UnknownClient.as_str();
            tracing::debug!(peer = %peer.address, reason, "discarded");
            self.metrics.discard("unknown", reason);
            return;
        };
        let origin = Origin::Udp {
            socket: Arc::clone(socket),
            listener,
            peer,
        };
        // Whatever is wrong with it, the next datagram is not affected.
        let _ = self.receive(datagram.to_vec(), config, client, origin);
    }

    /// Handles one packet of a known client. Never waits either. An error means
    /// that there will be no reply, and is recorded already.
    pub fn receive(
        self: &Arc<Self>,
        packet: Vec<u8>,
        config: Arc<Config>,
        client: Arc<Client>,
        origin: Origin,
    ) -> Result<(), Discard> {
        let request = Request {
            packet,
            received: Instant::now(),
            config,
            client: Arc::clone(&client),
            origin,
        };
        let result = self.handle(request);
        if let Err(reason) = result {
            self.metrics.discard(&client.name, reason.as_str());
        }
        result
    }

    fn handle(self: &Arc<Self>, request: Request) -> Result<(), Discard> {
        // No span either: they come all the time and would bury the others.
        if let Ok(packet) = Packet::parse(&request.packet)
            && packet.code == Code::STATUS_SERVER
        {
            let reply = self.answer_status(&packet, &request)?;
            self.send_later(request, reply);
            return Ok(());
        }
        // A known State continues a trace. It is not verified yet, but it cannot
        // be guessed, and nothing else is done with it here.
        let trace = Packet::parse(&request.packet)
            .ok()
            .and_then(|p| p.attributes().ok())
            .and_then(|a| self.eap.trace_of(&a));
        let peer = request.origin.peer();
        let span = tracing::info_span!(
            names::span::REQUEST,
            otel.kind = "server",
            radius.client = request.client.name,
            network.peer.address = %peer.ip(),
            // Signed, because unsigned numbers arrive as text.
            network.peer.port = i64::from(peer.port()),
            network.transport = request.origin.transport(),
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
        let result = self.admit(request, trace.is_some());
        if let Err(reason) = result {
            note_discard(reason);
        }
        result
    }

    fn answer_status(&self, packet: &Packet<'_>, request: &Request) -> Result<Arc<[u8]>, Discard> {
        let client = &request.client;
        self.metrics.request(&client.name, code_name(packet.code));
        let code = request.origin.status_code(&request.config);
        let reply = self
            .status
            .answer(
                packet,
                code,
                &request.config,
                client,
                request.origin.asker(),
                request.received,
            )
            .inspect_err(|reason| tracing::debug!(reason = reason.as_str(), "discarded"))?;
        let took = request.received.elapsed();
        (self.metrics).response(&client.name, code_name(code), "status_server", took);
        Ok(reply.into())
    }

    /// For replies that are ready at once.
    fn send_later(&self, request: Request, reply: Arc<[u8]>) {
        self.tasks.spawn(async move {
            if let Err(error) = request.origin.send(reply).await {
                tracing::warn!(%error, "cannot send a reply");
            }
        });
    }

    /// Verifies a request and starts processing it.
    fn admit(self: &Arc<Self>, request: Request, continues: bool) -> Result<(), Discard> {
        let client = &request.client;
        let packet = Packet::parse(&request.packet).map_err(|_| Discard::MalformedPacket)?;
        let code = code_name(packet.code);
        Span::current().record("radius.request.code", code);
        self.metrics.request(&client.name, code);
        match request.origin.service(&request.config, packet.code) {
            Ok(Service::Authentication) => {
                match packet.attributes() {
                    Ok(attributes) => authentication::verify(&packet, &attributes, client)?,
                    // RFC 2865 section 5 asks for a reject. That would answer
                    // forged packets, so only clients without integrity
                    // protection get one.
                    Err(_)
                        if client.require_message_authenticator || request.origin.is_radsec() =>
                    {
                        return Err(Discard::MalformedAttributes);
                    }
                    Err(_) => {}
                }
                let max = request.config.server.max_inflight.get();
                self.start(request, Service::Authentication, max, continues)
            }
            Ok(Service::Accounting) => {
                accounting::verify(&packet, client)?;
                let max = (request.config.accounting.as_ref()).map_or(0, |a| a.max_inflight.get());
                self.start(request, Service::Accounting, max, false)
            }
            Err(_) if request.origin.is_radsec() && reply::is_request(packet.code) => {
                self.refuse(request)
            }
            Err(reason) => Err(reason),
        }
    }

    /// Says that this server does not do what a request asks for. Otherwise the
    /// client would wait for each of them.
    fn refuse(&self, request: Request) -> Result<(), Discard> {
        let packet = Packet::parse(&request.packet).map_err(|_| Discard::MalformedPacket)?;
        packet
            .attributes()
            .map_err(|_| Discard::MalformedAttributes)?;
        let secret = request.client.secret.expose_secret();
        let reply = reply::unsupported(&packet, secret).map_err(|_| Discard::ReplyTooLong)?;
        let code = code_name(Code::PROTOCOL_ERROR);
        Span::current().record("radius.response.code", code);
        let took = request.received.elapsed();
        (self.metrics).response(&request.client.name, code, "none", took);
        self.send_later(request, reply.into());
        Ok(())
    }

    /// Starts processing a verified request, unless that was done before.
    fn start(
        self: &Arc<Self>,
        request: Request,
        service: Service,
        max: usize,
        continues: bool,
    ) -> Result<(), Discard> {
        let client = &request.client;
        let packet = Packet::parse(&request.packet).map_err(|_| Discard::MalformedPacket)?;
        let lane = match service {
            Service::Authentication => &self.authentication,
            Service::Accounting => &self.accounting,
        };
        let key = Key {
            path: request.origin.path(),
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
                self.send_later(request, reply);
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
                let result = match service {
                    Service::Accounting => pipeline.record_and_reply(&request, ticket).await,
                    Service::Authentication => {
                        pipeline
                            .authenticate_and_reply(&request, ticket, continues)
                            .await
                    }
                };
                if let Err(reason) = result {
                    note_discard(reason);
                    (pipeline.metrics).discard(&request.client.name, reason.as_str());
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
        request.origin.send(reply).await.map_err(|error| {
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

    fn duplicate(&self, client: &Client, action: &'static str) {
        Span::current().record("radius.duplicate", action);
        self.metrics.duplicate(&client.name, action);
    }
}

/// Says in a trace what a step was: what it did, not how it ended. Both parts
/// must come from a bounded set, because tools group spans by name.
pub(crate) fn name_step(method: Method, what: &str) {
    trace::rename(&Span::current(), format!("{}: {what}", method.as_str()));
}

fn note_discard(reason: Discard) {
    let reason = reason.as_str();
    Span::current().record("radius.discard.reason", reason);
    tracing::debug!(reason, "discarded");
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
        Code::DISCONNECT_REQUEST => "Disconnect-Request",
        Code::COA_REQUEST => "CoA-Request",
        Code::PROTOCOL_ERROR => "Protocol-Error",
        _ => "other",
    }
}
