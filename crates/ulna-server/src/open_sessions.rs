//! Counting the connections that last, for the metrics.

use std::{collections::HashSet, time::Duration};

use ulna_telemetry::metrics::Metrics;

use crate::config::SharedConfig;

const INTERVAL: Duration = Duration::from_secs(60);

/// Works for as long as the server runs.
pub async fn watch(config: SharedConfig, metrics: Metrics) {
    let mut seen = HashSet::new();
    loop {
        let snapshot = config.load();
        if let Some(accounting) = &snapshot.accounting {
            // The health check reports what is wrong with the database.
            if let Ok(counts) = accounting.database.open_sessions().await {
                // A client whose last connection ended is no longer in there.
                let mut ended = seen.clone();
                for (client, count) in counts {
                    metrics.accounting_sessions(&client, count);
                    ended.remove(&client);
                    seen.insert(client);
                }
                for client in &ended {
                    metrics.accounting_sessions(client, 0);
                }
            }
        }
        drop(snapshot);
        tokio::time::sleep(INTERVAL).await;
    }
}
