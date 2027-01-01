//! Names of every metric, span and attribute the server emits.
//!
//! Metric attributes must have a bounded set of values: never put user names,
//! MAC addresses, IP addresses or session IDs on a metric.

pub mod metric {
    pub const SERVER_REQUESTS: &str = "radius.server.requests";
    pub const SERVER_REQUEST_DURATION: &str = "radius.server.request.duration";
    pub const SERVER_DISCARDS: &str = "radius.server.discards";
    pub const SERVER_DUPLICATES: &str = "radius.server.duplicates";
    pub const SERVER_READY: &str = "radius.server.ready";
    pub const SERVER_INFLIGHT: &str = "radius.server.inflight";
    pub const AUTH_DURATION: &str = "radius.auth.duration";
    pub const AUTH_RESULTS: &str = "radius.auth.results";
    pub const AUTH_REASONS: &str = "radius.auth.reasons";
    /// What takes time within an authentication, besides the database.
    pub const STEP_DURATION: &str = "radius.step.duration";
    pub const ACCOUNTING_RECORDS: &str = "radius.accounting.records";
    pub const ACCOUNTING_READY: &str = "radius.accounting.ready";
    pub const ACCOUNTING_SESSIONS: &str = "radius.accounting.sessions";
    pub const CLIENTS_COUNT: &str = "radius.clients.count";
    pub const CLIENTS_CHECKED: &str = "radius.clients.checked";
    pub const CERTIFICATE_EXPIRY: &str = "radius.certificate.expiry";
    pub const RADSEC_CONNECTIONS: &str = "radius.radsec.connections";
    pub const RADSEC_HANDSHAKES: &str = "radius.radsec.handshakes";
    pub const EAP_SESSIONS: &str = "radius.eap.sessions";
    pub const CONFIG_RELOADS: &str = "radius.config.reloads";
    // From the semantic conventions of OpenTelemetry.
    pub const HTTP_REQUEST_DURATION: &str = "http.server.request.duration";
    pub const DB_DURATION: &str = "db.client.operation.duration";
    pub const DB_CONNECTIONS: &str = "db.client.connection.count";
    pub const DB_CONNECTIONS_MAX: &str = "db.client.connection.max";
    pub const PROCESS_CPU_TIME: &str = "process.cpu.time";
    pub const PROCESS_MEMORY: &str = "process.memory.usage";
    pub const PROCESS_UPTIME: &str = "process.uptime";
    pub const CPU_COUNT: &str = "system.cpu.logical.count";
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
    // The metrics of durations are made from these.
    pub const DB_QUERY: &str = "db.query";
    pub const STEPS: [&str; 3] = ["password.wait", "password.verify", "tls.handshake"];
}
