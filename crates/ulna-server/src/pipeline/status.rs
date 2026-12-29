//! Status-Server (RFC 5997): clients ask whether the server is there.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use secrecy::ExposeSecret;
use ulna_proto::{Code, MessageAuthenticator, Packet, ResponseBuilder};

use super::Discard;
use crate::{clients::Client, config::Config, health::Health};

const WINDOW: Duration = Duration::from_secs(1);
const MAX_PER_WINDOW: u32 = 10;

pub(super) struct Status {
    health: Arc<Health>,
    recent: Mutex<Recent>,
}

/// Queries of the current window. Only verified ones count, so the sources
/// are configured clients and nobody can use up the share of another.
struct Recent {
    since: Instant,
    queries: HashMap<SocketAddr, u32>,
}

impl Status {
    pub fn new(health: Arc<Health>) -> Self {
        Self {
            health,
            recent: Mutex::new(Recent {
                since: Instant::now(),
                queries: HashMap::new(),
            }),
        }
    }

    /// The reply says no more than that: `code` is what the port answers with.
    pub fn answer(
        &self,
        packet: &Packet<'_>,
        code: Code,
        config: &Config,
        client: &Client,
        source: SocketAddr,
        now: Instant,
    ) -> Result<Vec<u8>, Discard> {
        if !(config.server.status_server && client.status_server) {
            return Err(Discard::UnsupportedCode);
        }
        let secret = client.secret.expose_secret();
        // Whatever the client's setting for Access-Request.
        match packet.verify_message_authenticator(secret) {
            Ok(MessageAuthenticator::Valid) => {}
            Ok(MessageAuthenticator::Missing) => {
                return Err(Discard::MissingMessageAuthenticator);
            }
            Err(_) => return Err(Discard::InvalidMessageAuthenticator),
        }
        if !self.admit(source, now) {
            return Err(Discard::TooManyStatusQueries);
        }
        let is_ready = if code == Code::ACCOUNTING_RESPONSE {
            self.health.is_accounting_ready()
        } else {
            self.health.is_ready()
        };
        if !is_ready {
            return Err(Discard::NotReady);
        }
        Ok(ResponseBuilder::new(code, packet).finish(secret))
    }

    fn admit(&self, source: SocketAddr, now: Instant) -> bool {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        if now.saturating_duration_since(recent.since) >= WINDOW {
            recent.since = now;
            recent.queries.clear();
        }
        let count = recent.queries.entry(source).or_default();
        *count = count.saturating_add(1);
        *count <= MAX_PER_WINDOW
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_so_many_queries_are_answered() {
        let status = Status::new(Arc::default());
        let start = Instant::now() + WINDOW;
        let [one, other] = [1, 2].map(|n| SocketAddr::from(([192, 0, 2, n], 0)));
        for _ in 0..MAX_PER_WINDOW {
            assert!(status.admit(one, start));
        }
        assert!(!status.admit(one, start));
        assert!(status.admit(other, start), "each source has its own share");
        assert!(status.admit(one, start + WINDOW));
    }
}
