//! Recording an Accounting-Request (design 0016).

use secrecy::ExposeSecret;
use tracing::Span;
use ulna_auth::{AccountingError, AccountingRecord, Report};
use ulna_proto::{AttributeType, Packet};

use super::{Pipeline, Request, dedup::Ticket, discard::Discard, reply};
use crate::{class, clients::Client};

impl Pipeline {
    /// Replies only if the report is stored: the client then forgets it.
    pub(super) async fn record_and_reply(
        &self,
        request: &Request,
        ticket: Ticket,
    ) -> Result<(), Discard> {
        let packet = Packet::parse(&request.packet).map_err(|_| Discard::MalformedPacket)?;
        let attributes = (packet.attributes()).map_err(|_| Discard::MalformedAttributes)?;
        let secret = request.client.secret.expose_secret();
        let mut record = AccountingRecord::parse(&attributes).map_err(|error| match error {
            AccountingError::Invalid => Discard::InvalidAccounting,
            AccountingError::UnsupportedStatus => Discard::UnsupportedAccountingStatus,
        })?;
        let span = Span::current();
        span.record("radius.accounting.status", record.status());
        if let Report::Session(session) = &mut record.report {
            let classes = || attributes.all(AttributeType::CLASS);
            if let Some(user) = classes().find_map(|c| class::open(request.class_secret(), c)) {
                session.user_name = Some(user);
            } else {
                // The key was changed since the user logged in.
                session.user_name_is_outer = classes().any(class::is_ours);
            }
            if request.config.telemetry.include_user_name {
                // Some clients make it from the MAC address or the name.
                span.record("radius.accounting.session_id", &session.session_id);
                span.record("user.name", session.user_name.as_deref());
            }
        }
        let settings = (request.config.accounting.as_ref()).ok_or(Discard::UnsupportedCode)?;
        let client = &request.client.name;
        if let Err(error) = settings.database.record(client, &record).await {
            tracing::error!(%error, client, "cannot store a report, not answering");
            return Err(Discard::AccountingFailed);
        }
        self.metrics.accounting_record(client, record.status());
        let reply = reply::accounting(&packet, secret).map_err(|_| Discard::ReplyTooLong)?;
        let code = ulna_proto::Code::ACCOUNTING_RESPONSE;
        self.reply(request, ticket, code, reply, "accounting").await
    }
}

pub(super) fn verify(packet: &Packet<'_>, client: &Client) -> Result<(), Discard> {
    let secret = client.secret.expose_secret();
    if !packet.verify_accounting_request(secret) {
        return Err(Discard::InvalidRequestAuthenticator);
    }
    if packet.attributes().is_err() {
        return Err(Discard::MalformedAttributes);
    }
    // RFC 2866 does not know Message-Authenticator. Checking one would be of no
    // use as long as it may be missing: a forger would leave it out.
    Ok(())
}
