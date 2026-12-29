//! Names of every metric, span and attribute the server emits.
//!
//! Metric attributes must have a bounded set of values: never put user names,
//! MAC addresses, IP addresses or session IDs on a metric.

pub mod metric {
    pub const SERVER_REQUESTS: &str = "radius.server.requests";
    pub const SERVER_RESPONSES: &str = "radius.server.responses";
    pub const SERVER_REQUEST_DURATION: &str = "radius.server.request.duration";
    pub const SERVER_DISCARDS: &str = "radius.server.discards";
    pub const SERVER_DUPLICATES: &str = "radius.server.duplicates";
    pub const SERVER_READY: &str = "radius.server.ready";
    pub const SERVER_INFLIGHT: &str = "radius.server.inflight";
    pub const AUTH_DURATION: &str = "radius.auth.duration";
    pub const ACCOUNTING_RECORDS: &str = "radius.accounting.records";
    pub const ACCOUNTING_READY: &str = "radius.accounting.ready";
    pub const RADSEC_CONNECTIONS: &str = "radius.radsec.connections";
    pub const RADSEC_HANDSHAKES: &str = "radius.radsec.handshakes";
    pub const EAP_SESSIONS: &str = "radius.eap.sessions";
    /// From the semantic conventions of OpenTelemetry.
    pub const HTTP_REQUEST_DURATION: &str = "http.server.request.duration";
    pub const CONFIG_RELOADS: &str = "radius.config.reloads";
}

/// The target of the records of who changed what. They have names of people, so
/// they are logs only and never become part of a span.
pub const AUDIT_TARGET: &str = "ulna_api::audit";

pub mod span {
    /// One RADIUS packet. The first packet of an authentication is the parent
    /// of the packets that follow it.
    pub const REQUEST: &str = "radius.request";
    /// One request to the management API.
    pub const HTTP_REQUEST: &str = "http.request";
    pub const SESSION_EXPIRED: &str = "radius.session.expired";
}
