//! Measures how many logins a RADIUS server takes. `scripts/benchmark.sh`
//! prepares what it needs.

mod args;
mod load;
mod nas;
mod peer;
mod report;
mod scenario;
mod tls;
mod transport;
mod usage;

use std::{error::Error, process::ExitCode};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn main() -> ExitCode {
    let result = args::parse(std::env::args().skip(1)).and_then(|options| {
        tokio::runtime::Runtime::new()?.block_on(report::measure_all(&options))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
