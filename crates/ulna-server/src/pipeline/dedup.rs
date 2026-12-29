//! Duplicate detection (RFC 5080 section 2.2.2).

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use ulna_proto::Authenticator;

use super::origin::Path;

/// RFC 5080: no less than 5 seconds and no more than 30.
const KEEP_REPLIES: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub path: Path,
    pub identifier: u8,
}

pub struct Dedup {
    state: Arc<Mutex<State>>,
    capacity: usize,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    /// Answered entries, oldest first.
    expiry: VecDeque<(Instant, Key, u64)>,
    next_generation: u64,
}

struct Entry {
    authenticator: Authenticator,
    /// Tells this entry from an earlier or later one with the same key.
    generation: u64,
    /// `None` while the request is being processed.
    reply: Option<Arc<[u8]>>,
}

pub enum Lookup {
    New(Ticket),
    InProgress,
    Answered(Arc<[u8]>),
    Full,
}

/// Permission to process a request. Dropping it without an answer forgets the
/// request, so that a retransmission is processed again.
#[must_use]
pub struct Ticket {
    state: Arc<Mutex<State>>,
    key: Key,
    generation: u64,
}

impl Dedup {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Arc::default(),
            capacity,
        }
    }

    /// Call only for packets that passed verification: others must not affect
    /// the cache.
    pub fn begin(&self, key: Key, authenticator: &Authenticator, now: Instant) -> Lookup {
        let mut state = lock(&self.state);
        state.purge(now);
        match state.entries.get(&key) {
            Some(e) if e.authenticator == *authenticator => {
                return e.reply.clone().map_or(Lookup::InProgress, Lookup::Answered);
            }
            None if state.entries.len() >= self.capacity => return Lookup::Full,
            _ => {}
        }
        let generation = state.next_generation;
        state.next_generation += 1;
        state.entries.insert(
            key,
            Entry {
                authenticator: *authenticator,
                generation,
                reply: None,
            },
        );
        Lookup::New(Ticket {
            state: Arc::clone(&self.state),
            key,
            generation,
        })
    }
}

impl Ticket {
    /// Records the reply. Returns false if a newer request took this one's
    /// place, in which case the reply must not be sent.
    #[must_use]
    pub fn answer(self, reply: Arc<[u8]>, now: Instant) -> bool {
        let mut state = lock(&self.state);
        let Some(entry) = state
            .entries
            .get_mut(&self.key)
            .filter(|e| e.generation == self.generation)
        else {
            return false;
        };
        entry.reply = Some(reply);
        state
            .expiry
            .push_back((now + KEEP_REPLIES, self.key, self.generation));
        true
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        if state
            .entries
            .get(&self.key)
            .is_some_and(|e| e.generation == self.generation && e.reply.is_none())
        {
            state.entries.remove(&self.key);
        }
    }
}

impl State {
    fn purge(&mut self, now: Instant) {
        while let Some((_, key, generation)) = self.expiry.pop_front_if(|(at, ..)| *at <= now) {
            if self
                .entries
                .get(&key)
                .is_some_and(|e| e.generation == generation)
            {
                self.entries.remove(&key);
            }
        }
    }
}

/// Every update leaves the state consistent, so a panic elsewhere is harmless.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(identifier: u8) -> Key {
        let address: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        Key {
            path: Path::Udp {
                listener: address,
                peer: address,
            },
            identifier,
        }
    }

    fn new(lookup: Lookup) -> Ticket {
        match lookup {
            Lookup::New(ticket) => ticket,
            _ => panic!("expected a new request"),
        }
    }

    #[test]
    fn retransmissions_get_the_same_reply_until_it_expires() {
        let dedup = Dedup::new(10);
        let now = Instant::now();
        let ticket = new(dedup.begin(key(1), &[1; 16], now));
        assert!(matches!(
            dedup.begin(key(1), &[1; 16], now),
            Lookup::InProgress
        ));
        assert!(ticket.answer(Arc::from(*b"reply"), now));
        let later = now + KEEP_REPLIES - Duration::from_millis(1);
        assert!(
            matches!(dedup.begin(key(1), &[1; 16], later), Lookup::Answered(r) if *r == *b"reply")
        );
        drop(new(dedup.begin(key(1), &[1; 16], now + KEEP_REPLIES)));
    }

    #[test]
    fn a_new_authenticator_replaces_the_old_request() {
        let dedup = Dedup::new(10);
        let now = Instant::now();
        let old = new(dedup.begin(key(1), &[1; 16], now));
        let current = new(dedup.begin(key(1), &[2; 16], now));
        assert!(
            !old.answer(Arc::from(*b"old"), now),
            "a stale reply must not be sent"
        );
        assert!(matches!(
            dedup.begin(key(1), &[2; 16], now),
            Lookup::InProgress
        ));
        assert!(current.answer(Arc::from(*b"new"), now));
    }

    #[test]
    fn an_unanswered_request_can_be_retried() {
        let dedup = Dedup::new(10);
        let now = Instant::now();
        drop(new(dedup.begin(key(1), &[1; 16], now)));
        drop(new(dedup.begin(key(1), &[1; 16], now)));
    }

    #[test]
    fn size_is_limited() {
        let dedup = Dedup::new(1);
        let now = Instant::now();
        let ticket = new(dedup.begin(key(1), &[1; 16], now));
        assert!(matches!(dedup.begin(key(2), &[1; 16], now), Lookup::Full));
        assert!(ticket.answer(Arc::from(*b"x"), now));
        drop(new(dedup.begin(key(2), &[1; 16], now + KEEP_REPLIES)));
        assert!(lock(&dedup.state).entries.is_empty());
    }
}
