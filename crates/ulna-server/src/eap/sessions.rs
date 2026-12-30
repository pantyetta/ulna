//! EAP conversations waiting for the peer, found by their State.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use secrecy::ExposeSecret;
use ulna_auth::{MacAddress, Method, Reason, VlanId};
use ulna_eap::Session;
use ulna_telemetry::{metrics::Metrics, names, trace::TraceParent};

use super::EapError;
use crate::clients::Client;

pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_SESSIONS: usize = 10_000;

pub(super) type State = [u8; 16];

pub(super) struct Sessions {
    waiting: Mutex<HashMap<State, Stored>>,
    metrics: Metrics,
}

pub(super) struct Stored {
    pub session: Session,
    pub client: Arc<Client>,
    pub started: Instant,
    pub last_request: Instant,
    pub trace: TraceParent,
    /// The device to authenticate, if it is one rather than a user.
    pub device: Option<MacAddress>,
    /// Where to put the user, once a login was right. The conversation can
    /// still fail.
    pub vlan: Option<VlanId>,
}

impl Stored {
    pub fn method(&self) -> Method {
        if self.device.is_some() {
            Method::MacEapMd5
        } else {
            self.session.method()
        }
    }
}

impl Sessions {
    pub fn new(metrics: Metrics) -> Self {
        Self {
            waiting: Mutex::default(),
            metrics,
        }
    }

    /// Stores a conversation under a new, unpredictable State.
    pub fn insert(&self, stored: Stored) -> Result<State, EapError> {
        let mut state = State::default();
        getrandom::fill(&mut state).map_err(EapError::Random)?;
        let mut sessions = self.lock();
        if sessions.len() >= MAX_SESSIONS {
            return Err(EapError::Full);
        }
        sessions.insert(state, stored);
        self.metrics.eap_sessions(1);
        Ok(state)
    }

    pub fn trace_of(&self, state: &State) -> Option<TraceParent> {
        Some(self.lock().get(state)?.trace.clone())
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// A conversation belongs to one client and one shared secret.
    pub fn take(&self, state: &State, client: &Client) -> Option<Stored> {
        let mut sessions = self.lock();
        let stored = sessions.get(state)?;
        let same = stored.client.name == client.name
            && stored.client.secret.expose_secret() == client.secret.expose_secret();
        if !same {
            return None;
        }
        self.metrics.eap_sessions(-1);
        sessions.remove(state)
    }

    /// Forgets conversations whose peer went silent, and reports them.
    pub fn sweep(&self, now: Instant) {
        let expired: Vec<_> = self
            .lock()
            .extract_if(|_, s| now.saturating_duration_since(s.last_request) >= IDLE_TIMEOUT)
            .collect();
        for (_, stored) in expired {
            let method = stored.method().as_str();
            let span = tracing::info_span!(
                names::span::SESSION_EXPIRED,
                radius.client = stored.client.name,
                radius.auth.method = method,
                radius.auth.reason = stored.session.failing().map(Reason::as_str),
            );
            stored.trace.adopt(&span);
            let _entered = span.entered();
            // Many peers leave as soon as they know that they are refused.
            let reason = stored.session.failing().map(Reason::as_str);
            let detail = if reason.is_some() {
                "the peer left after it was refused"
            } else {
                "the peer stopped answering, perhaps because it does not trust \
                 the server certificate"
            };
            tracing::info!(
                client = stored.client.name,
                method,
                reason,
                detail,
                "authentication abandoned"
            );
            self.metrics.eap_sessions(-1);
            let took = stored
                .last_request
                .saturating_duration_since(stored.started);
            self.metrics.authentication(
                &stored.client.name,
                method,
                "abandoned",
                reason.unwrap_or("no_answer"),
                took,
            );
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<State, Stored>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
