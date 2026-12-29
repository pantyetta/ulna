//! How many requests are processed at once.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use ulna_telemetry::metrics::Metrics;

/// Limits how many requests are processed at once.
pub(super) struct Limiter {
    inflight: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl Limiter {
    pub fn new(metrics: Metrics) -> Self {
        Self {
            inflight: Arc::default(),
            metrics,
        }
    }

    /// Ongoing authentications may use every slot, new ones only 90% of them
    /// (RFC 5080 section 2.2.3).
    pub fn acquire(&self, max: usize, continues: bool) -> Option<Slot> {
        let limit = if continues {
            max
        } else {
            (max - max / 10).max(1)
        };
        self.inflight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        self.metrics.inflight(1);
        Some(Slot {
            inflight: Arc::clone(&self.inflight),
            metrics: self.metrics.clone(),
        })
    }
}

pub(super) struct Slot {
    inflight: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        self.metrics.inflight(-1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_reserved_for_ongoing_authentications() {
        let limiter = Limiter::new(Metrics::new());
        let mut slots: Vec<_> = (0..9)
            .map(|_| limiter.acquire(10, false).unwrap())
            .collect();
        assert!(limiter.acquire(10, false).is_none());
        slots.push(limiter.acquire(10, true).unwrap());
        assert!(limiter.acquire(10, true).is_none());
        slots.truncate(8);
        assert!(limiter.acquire(10, false).is_some());
        drop(slots);
        assert!(
            limiter.acquire(1, false).is_some(),
            "a limit of one still admits"
        );
    }
}
