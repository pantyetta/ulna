//! Deleting connections that were kept for long enough (design 0017).

use std::time::Duration;

use ulna_auth::StoreError;

use crate::config::{Accounting, SharedConfig};

const INTERVAL: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(300);
/// Leaves room for the reports of clients.
const PAUSE: Duration = Duration::from_millis(100);

/// Works for as long as the server runs. Several servers do not get in the way
/// of each other.
pub async fn watch(config: SharedConfig) {
    loop {
        let snapshot = config.load_full();
        let result = match &snapshot.accounting {
            Some(accounting) => delete_old(accounting).await,
            None => Ok(0),
        };
        drop(snapshot);
        let wait = match result {
            Ok(0) => INTERVAL,
            Ok(count) => {
                tracing::info!(count, "deleted connections older than accounting.keep_days");
                INTERVAL
            }
            Err(error) => {
                tracing::error!(%error, "cannot delete old connections, trying again later");
                RETRY
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn delete_old(accounting: &Accounting) -> Result<u64, StoreError> {
    let mut total = 0;
    loop {
        let deleted = (accounting.database)
            .prune_sessions(accounting.keep_days)
            .await?;
        if deleted == 0 {
            return Ok(total);
        }
        total += deleted;
        tokio::time::sleep(PAUSE).await;
    }
}
