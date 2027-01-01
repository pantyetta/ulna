//! Counting the connections that last, for the metrics.

use std::{collections::HashMap, time::Duration};

use ulna_telemetry::metrics::Metrics;

use crate::config::SharedConfig;

const INTERVAL: Duration = Duration::from_secs(60);

/// Works for as long as the server runs.
pub async fn watch(config: SharedConfig, metrics: Metrics) {
    let mut counts = HashMap::new();
    loop {
        let snapshot = config.load();
        if let Some(accounting) = &snapshot.accounting {
            // The health check reports what is wrong with the database.
            if let Ok(now) = accounting.database.open_sessions().await {
                // A client whose last connection ended is no longer in there.
                counts.values_mut().for_each(|count| *count = 0);
                counts.extend(now);
            }
        } else {
            counts.clear();
        }
        metrics.accounting_sessions(
            counts
                .iter()
                .map(|(client, count)| (client.as_str(), *count)),
        );
        drop(snapshot);
        tokio::time::sleep(INTERVAL).await;
    }
}
