//! Answering an Access-Request.

use std::time::Instant;

use secrecy::ExposeSecret;
use tracing::{Instrument, Span, field};
use ulna_auth::{
    AccessRequest, AuthError, Decision, Method, Outcome, Reason, StoreError, authenticate_device,
    claimed_device, readable,
};
use ulna_proto::{AttributeType, Attributes, MessageAuthenticator, Packet};

use super::{Pipeline, Request, dedup::Ticket, discard::Discard, name_step, reply};
use crate::{
    class,
    clients::Client,
    eap::{Answer, EapError},
};

impl Pipeline {
    pub(super) async fn authenticate_and_reply(
        &self,
        request: &Request,
        ticket: Ticket,
        continues: bool,
    ) -> Result<(), Discard> {
        let packet = Packet::parse(&request.packet).map_err(|_| Discard::MalformedPacket)?;
        // The first packet stands for the whole authentication in a trace. What
        // it did itself is a step like the packets that follow.
        let step = if continues {
            Span::current()
        } else {
            tracing::info_span!("authenticate")
        };
        let (decision, started) = self
            .authenticate(&packet, request, &Span::current())
            .instrument(step)
            .await?;
        let method = decision.method.as_str();
        self.record_decision(&packet, request, &decision, started);
        let mut outcome = decision.outcome;
        if let Outcome::Accept(attributes) = &mut outcome {
            if let Some(vlan) = decision.vlan {
                attributes.extend(vlan.attributes());
            }
            if let Some(accounting) = &request.config.accounting {
                let secret = request.class_secret();
                // The client knows User-Name, but not what was inside EAP.
                let class = (decision.identity.as_deref()).and_then(|i| class::seal(secret, i));
                attributes.extend(class.map(|class| (AttributeType::CLASS, class)));
                attributes.extend(accounting.interim_interval.map(|seconds| {
                    let value = seconds.to_be_bytes().to_vec();
                    (AttributeType::ACCT_INTERIM_INTERVAL, value)
                }));
            }
        }
        let (code, reply) = reply::build(&packet, outcome, request.client.secret.expose_secret())
            .map_err(|_| Discard::ReplyTooLong)?;
        self.reply(request, ticket, code, reply, method).await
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
            name_step(decision.method, "login");
            return Ok((decision, request.received));
        }
        self.authenticator
            .authenticate(&request.config.directory, &access)
            .await
            .map(|decision| {
                name_step(decision.method, "login");
                (decision, request.received)
            })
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
            .map(readable);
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
        self.metrics
            .authentication(&request.client.name, method, result, reason, took);
    }
}

fn store_failed(error: &StoreError) -> Discard {
    tracing::error!(%error, "cannot check the user, not answering");
    Discard::UserStoreFailed
}

pub(super) fn verify(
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
