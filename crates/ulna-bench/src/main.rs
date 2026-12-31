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
mod users;

use std::{error::Error, process::ExitCode};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    let result = if args.next_if(|first| first == "users").is_some() {
        users::print(args)
    } else {
        args::parse(args).and_then(|options| {
            tokio::runtime::Runtime::new()?.block_on(report::measure_all(&options))
        })
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
