//! Recording connections (design 0016). Which row a report belongs to is
//! decided here; the statements are in the module of each kind of database.

use ulna_auth::{AccountingRecord, SessionEvent, StoreError};

use crate::Database;

/// A connection that began this close to another with the same number is the
/// same: clocks and counters of a NAS are not exact.
const TOLERANCE: i64 = 300 * SECOND;
/// A Start this soon after the end is a late one: the NAS missed the reply.
const LATE_START: i64 = 30 * SECOND;
/// Times are in microseconds since 1970.
pub(crate) const SECOND: i64 = 1_000_000;
/// The cause of the end if the NAS restarted without reporting any.
pub(crate) const LOST: &str = "lost";

/// A row with the same client, NAS and Acct-Session-Id.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Known {
    pub id: i64,
    pub started_at: i64,
    pub updated_at: i64,
    pub stopped_at: Option<i64>,
    /// Ended because the NAS restarted, so perhaps not at all.
    pub lost: bool,
}

/// The times after a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Times {
    pub started_at: i64,
    pub updated_at: i64,
    pub stopped_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Place {
    New(Times),
    Known {
        id: i64,
        times: Times,
        /// The connection was not lost after all.
        found_again: bool,
    },
}

/// `known` has the newest row first. `at` is when the NAS saw the event.
pub(crate) fn place(known: &[Known], event: SessionEvent, at: i64, duration: Option<u32>) -> Place {
    let started_at = match (event, duration) {
        (SessionEvent::Start, _) => Some(at),
        (_, duration) => duration.map(|d| at - i64::from(d) * SECOND),
    };
    let distance = |k: &Known| started_at.map_or(0, |s| (s - k.started_at).abs());
    let is_same = |k: &&Known| {
        let is_new =
            event == SessionEvent::Start && k.stopped_at.is_some_and(|end| at > end + LATE_START);
        distance(k) <= TOLERANCE && !is_new
    };
    // The first of the closest ones, so the newest if the start is not known.
    let Some(row) = known.iter().filter(is_same).min_by_key(|k| distance(k)) else {
        return Place::New(Times {
            started_at: started_at.unwrap_or(at),
            updated_at: at,
            stopped_at: (event == SessionEvent::Stop).then_some(at),
        });
    };
    let found_again =
        row.lost && (event == SessionEvent::Stop || row.stopped_at.is_some_and(|end| at > end));
    let ended = row.stopped_at.filter(|_| !found_again);
    Place::Known {
        id: row.id,
        times: Times {
            started_at: match event {
                SessionEvent::Start => at.min(row.started_at),
                _ => row.started_at,
            },
            updated_at: at.max(row.updated_at),
            stopped_at: match event {
                // The first Stop has the best time.
                SessionEvent::Stop => ended.or(Some(at)),
                _ => ended,
            },
        },
        found_again,
    }
}

impl Database {
    /// Returns once the report is stored for good.
    pub async fn record(&self, client: &str, record: &AccountingRecord) -> Result<(), StoreError> {
        self.in_time(self.postgresql.record(client, record)).await
    }

    /// Fails if [`Database::record`] would.
    pub async fn probe_accounting(&self) -> Result<(), StoreError> {
        if self.in_time(self.postgresql.can_record()).await? {
            Ok(())
        } else {
            Err(StoreError::Unavailable(
                "no permission to SELECT, INSERT, UPDATE and DELETE ulna_sessions".into(),
            ))
        }
    }

    /// How many connections last, for each client that has any.
    pub async fn open_sessions(&self) -> Result<Vec<(String, i64)>, StoreError> {
        self.in_time(self.postgresql.open_sessions()).await
    }

    /// Deletes some connections that ended, or were last heard of, more than
    /// so many days ago. Returns how many; call again until there are none.
    pub async fn prune_sessions(&self, days: i32) -> Result<u64, StoreError> {
        let result = self.postgresql.prune_sessions(days).await;
        result.map_err(|e| StoreError::Unavailable(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::{Interim, Start, Stop};

    const T: i64 = 1_800_000_000 * SECOND;

    fn row(started: i64, updated: i64, stopped: Option<i64>, lost: bool) -> Known {
        Known {
            id: started,
            started_at: T + started * SECOND,
            updated_at: T + updated * SECOND,
            stopped_at: stopped.map(|s| T + s * SECOND),
            lost,
        }
    }

    /// The id, which is the start of the row, if it is a known one, and the
    /// times relative to `T`.
    fn placed(
        known: &[Known],
        event: SessionEvent,
        at: i64,
        duration: Option<u32>,
    ) -> (Option<i64>, i64, i64, Option<i64>) {
        let (id, times) = match place(known, event, T + at * SECOND, duration) {
            Place::New(times) => (None, times),
            Place::Known { id, times, .. } => (Some(id), times),
        };
        let relative = |t: i64| (t - T) / SECOND;
        (
            id,
            relative(times.started_at),
            relative(times.updated_at),
            times.stopped_at.map(relative),
        )
    }

    #[test]
    fn reports_in_order() {
        assert_eq!(placed(&[], Start, 0, None), (None, 0, 0, None));
        let open = [row(0, 0, None, false)];
        assert_eq!(
            placed(&open, Interim, 600, Some(599)),
            (Some(0), 0, 600, None)
        );
        assert_eq!(
            placed(&open, Stop, 900, Some(901)),
            (Some(0), 0, 900, Some(900))
        );
        assert_eq!(placed(&open, Stop, 900, None), (Some(0), 0, 900, Some(900)));
    }

    #[test]
    fn reports_repeated_late_or_missing() {
        // No Start came.
        assert_eq!(placed(&[], Interim, 600, Some(600)), (None, 0, 600, None));
        assert_eq!(
            placed(&[], Stop, 600, Some(500)),
            (None, 100, 600, Some(600))
        );
        assert_eq!(placed(&[], Stop, 600, None), (None, 600, 600, Some(600)));
        // Behind the Stop.
        let ended = [row(0, 900, Some(900), false)];
        assert_eq!(placed(&ended, Start, 0, None), (Some(0), 0, 900, Some(900)));
        assert_eq!(
            placed(&ended, Interim, 600, Some(600)),
            (Some(0), 0, 900, Some(900))
        );
        assert_eq!(
            placed(&ended, Stop, 902, Some(900)),
            (Some(0), 0, 902, Some(900))
        );
    }

    #[test]
    fn a_number_used_again_is_another_connection() {
        let ended = [row(0, 900, Some(900), false)];
        assert_eq!(placed(&ended, Start, 931, None), (None, 931, 931, None));
        assert_eq!(
            placed(&ended, Stop, 5000, Some(60)),
            (None, 4940, 5000, Some(5000))
        );
        let short = [row(0, 10, Some(10), false)];
        assert_eq!(placed(&short, Start, 60, None), (None, 60, 60, None));
        // The reply to the only Start was lost.
        assert_eq!(placed(&short, Start, 12, None), (Some(0), 0, 12, Some(10)));
        // The old one never ended.
        let open = [row(0, 900, None, false)];
        assert_eq!(placed(&open, Start, 5000, None), (None, 5000, 5000, None));
        // A late report finds the older of two.
        let both = [row(5000, 5000, None, false), row(0, 900, None, false)];
        assert_eq!(
            placed(&both, Stop, 5100, Some(5095)),
            (Some(0), 0, 5100, Some(5100))
        );
        assert_eq!(
            placed(&both, Stop, 5100, Some(100)),
            (Some(5000), 5000, 5100, Some(5100))
        );
    }

    #[test]
    fn lost_connections_can_be_found_again() {
        let lost = [row(0, 600, Some(600), true)];
        assert_eq!(
            placed(&lost, Interim, 1200, Some(1200)),
            (Some(0), 0, 1200, None)
        );
        assert_eq!(
            placed(&lost, Stop, 1200, Some(1200)),
            (Some(0), 0, 1200, Some(1200))
        );
        // An old report does not bring it back.
        assert_eq!(
            placed(&lost, Interim, 300, Some(300)),
            (Some(0), 0, 600, Some(600))
        );
        assert_eq!(placed(&lost, Start, 700, None), (None, 700, 700, None));
    }
}
