//! Many logins at the same time, one after the other in each worker.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::task::JoinSet;

use crate::{Result, args::Options, nas::Nas, scenario::Scenario};

#[derive(Default)]
pub struct Outcome {
    /// How long each login took.
    pub times: Vec<Duration>,
    pub failures: u64,
    pub first_error: Option<String>,
}

impl Outcome {
    pub fn add(&mut self, other: Self) {
        self.times.extend(other.times);
        self.failures += other.failures;
        self.first_error = self.first_error.take().or(other.first_error);
    }
}

pub async fn run(
    options: &Options,
    scenario: &Arc<Scenario>,
    concurrency: usize,
    duration: Duration,
) -> Result<Outcome> {
    let server = options.server(scenario.method)?.address;
    let mut workers = JoinSet::new();
    let end = Instant::now() + duration;
    for _ in 0..concurrency {
        let nas = Nas::new(server, &options.secret).await?;
        workers.spawn(work(nas, Arc::clone(scenario), options.users, end));
    }
    let mut total = Outcome::default();
    while let Some(outcome) = workers.join_next().await {
        total.add(outcome??);
    }
    Ok(total)
}

async fn work(mut nas: Nas, scenario: Arc<Scenario>, users: u32, end: Instant) -> Result<Outcome> {
    let mut outcome = Outcome::default();
    while Instant::now() < end {
        let mut peer = scenario.peer(getrandom::u32()? % users)?;
        let start = Instant::now();
        match nas.log_in(peer.as_mut()).await {
            Ok(()) => outcome.times.push(start.elapsed()),
            Err(e) => {
                outcome.failures += 1;
                outcome.first_error.get_or_insert_with(|| e.to_string());
            }
        }
    }
    Ok(outcome)
}
