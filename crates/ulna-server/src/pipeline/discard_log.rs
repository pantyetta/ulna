//! Limits the warnings that anyone can cause by sending packets.

use std::{
    collections::HashMap,
    hash::Hash,
    mem,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// How long the same thing is not worth another warning.
const REPEAT_AFTER: Duration = Duration::from_secs(300);
const WINDOW: Duration = Duration::from_secs(60);
const MAX_PER_WINDOW: u32 = 10;

/// Remembers what was logged. That is never much: `MAX_PER_WINDOW` limits it.
pub(super) struct DiscardLog<K> {
    recent: Mutex<Recent<K>>,
}

struct Recent<K> {
    since: Instant,
    logged: u32,
    last: HashMap<K, Instant>,
    omitted: u64,
}

impl<K: Eq + Hash> DiscardLog<K> {
    pub fn new() -> Self {
        Self {
            recent: Mutex::new(Recent {
                since: Instant::now(),
                logged: 0,
                last: HashMap::new(),
                omitted: 0,
            }),
        }
    }

    /// Whether to log this, and how many others were left out since the last
    /// time.
    pub fn admit(&self, key: K, now: Instant) -> Option<u64> {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        let is_recent = |at: &Instant| now.saturating_duration_since(*at) < REPEAT_AFTER;
        if now.saturating_duration_since(recent.since) >= WINDOW {
            recent.since = now;
            recent.logged = 0;
            recent.last.retain(|_, at| is_recent(at));
        }
        if recent.logged >= MAX_PER_WINDOW || recent.last.get(&key).is_some_and(is_recent) {
            recent.omitted = recent.omitted.saturating_add(1);
            return None;
        }
        recent.logged += 1;
        recent.last.insert(key, now);
        Some(mem::take(&mut recent.omitted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_left_out_and_counted() {
        let log = DiscardLog::new();
        let start = Instant::now();
        assert_eq!(log.admit("one", start), Some(0));
        assert_eq!(log.admit("one", start), None);
        assert_eq!(log.admit("one", start + WINDOW), None);
        assert_eq!(log.admit("other", start + WINDOW), Some(2));
        assert_eq!(log.admit("one", start + REPEAT_AFTER), Some(0));
    }

    #[test]
    fn a_flood_of_different_keys_fills_neither_the_log_nor_the_memory() {
        let log = DiscardLog::new();
        let start = Instant::now() + WINDOW;
        let mut logged = 0;
        for minute in 0..20 {
            for key in 0..1000 {
                let now = start + WINDOW * minute;
                logged += u32::from(log.admit((minute, key), now).is_some());
            }
        }
        assert_eq!(logged, 20 * MAX_PER_WINDOW);
        let remembered = log.recent.lock().unwrap().last.len();
        assert!(remembered <= 5 * MAX_PER_WINDOW as usize, "{remembered}");
    }
}
