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
    pub const EAP_SESSIONS: &str = "radius.eap.sessions";
    pub const CONFIG_RELOADS: &str = "radius.config.reloads";
}

pub mod span {
    /// One RADIUS packet. The first packet of an authentication is the parent
    /// of the packets that follow it.
    pub const REQUEST: &str = "radius.request";
    pub const SESSION_EXPIRED: &str = "radius.session.expired";
}
