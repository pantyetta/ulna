//! Measures every scenario and prints a table.

use std::{
    fmt::Write,
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{
    Result,
    args::Options,
    load::{self, Outcome},
    scenario::Scenario,
    usage::{Usage, peak_memory},
};

const WARM_UP: Duration = Duration::from_millis(500);

#[derive(Default)]
struct Measured {
    /// One login at a time.
    alone: Outcome,
    loaded: Outcome,
    /// Logins per second in each round.
    rates: Vec<f64>,
    wall: Duration,
    usage: Usage,
}

pub async fn measure_all(options: &Options) -> Result<()> {
    let scenarios = Scenario::all(&options.certificates, options.tls)?;
    let mut results: Vec<_> = scenarios
        .into_iter()
        .map(|s| (Arc::new(s), Measured::default()))
        .collect();
    // Taking turns, so that whatever else the computer does hits all alike.
    for _ in 0..options.rounds {
        for (scenario, measured) in &mut results {
            measure(options, scenario, measured).await?;
        }
    }
    print(options, &mut results)?;
    if results
        .iter()
        .any(|(_, m)| m.loaded.failures + m.alone.failures > 0)
    {
        return Err("some logins failed: the numbers mean little".into());
    }
    Ok(())
}

async fn measure(
    options: &Options,
    scenario: &Arc<Scenario>,
    measured: &mut Measured,
) -> Result<()> {
    let alone = load::run(options, scenario, 1, WARM_UP).await?;
    measured.alone.add(alone);
    load::run(options, scenario, options.concurrency, WARM_UP).await?;

    let server = options.server(scenario.server)?;
    let (start, before) = (Instant::now(), Usage::now(options, server)?);
    let loaded = load::run(options, scenario, options.concurrency, options.duration).await?;
    let (wall, after) = (start.elapsed(), Usage::now(options, server)?);
    measured.usage.add_since(before, after);
    measured.wall += wall;
    measured
        .rates
        .push(loaded.times.len() as f64 / wall.as_secs_f64());
    measured.loaded.add(loaded);
    Ok(())
}

fn print(options: &Options, results: &mut [(Arc<Scenario>, Measured)]) -> Result<()> {
    println!(
        "{}, devices use {:?}, {} logins at a time, {} rounds of {} s, {} users of each kind\n",
        if options.radsec { "RadSec" } else { "UDP" },
        options.tls.version,
        options.concurrency,
        options.rounds,
        options.duration.as_secs_f64(),
        options.users
    );
    println!(
        "| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms \
         | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
    let mut summary = String::new();
    for (scenario, m) in results {
        let memory = peak_memory(options.server(scenario.server)?)?;
        let failed = m.loaded.failures + m.alone.failures;
        let logins = m.loaded.times.len().max(1) as f64;
        let rate = m.loaded.times.len() as f64 / m.wall.as_secs_f64();
        let lowest = m.rates.iter().copied().fold(f64::INFINITY, f64::min);
        let highest = m.rates.iter().copied().fold(0.0, f64::max);
        let each = |used: Duration| millis(used) / logins;
        let busy = |used: Duration| used.as_secs_f64() / m.wall.as_secs_f64();
        println!(
            "| {} | {} | {rate:.0} ({lowest:.0} - {highest:.0}) | {:.2} | {:.2} | {:.2} | {:.3} | {:.3} \
             | {:.1}, {:.1}, {:.1} | {memory} | {failed} |",
            scenario.name,
            scenario.stored,
            percentile(&mut m.alone.times, 50),
            percentile(&mut m.loaded.times, 50),
            percentile(&mut m.loaded.times, 99),
            each(m.usage.server),
            each(m.usage.database),
            busy(m.usage.server),
            busy(m.usage.database),
            busy(m.usage.own),
        );
        writeln!(
            summary,
            "{}\t{}\t{rate:.0}\t{memory}\t{:.2}\t{failed}",
            scenario.name,
            scenario.stored,
            busy(m.usage.server)
        )?;
        let errors = [&m.alone.first_error, &m.loaded.first_error];
        for error in errors.into_iter().flatten() {
            eprintln!("{} ({}): {error}", scenario.name, scenario.stored);
        }
    }
    if let Some(path) = &options.summary {
        fs::write(path, summary)?;
    }
    Ok(())
}

/// In milliseconds.
fn percentile(times: &mut [Duration], percent: usize) -> f64 {
    times.sort_unstable();
    let at = times.len().saturating_sub(1) * percent / 100;
    times.get(at).copied().map_or(f64::NAN, millis)
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
