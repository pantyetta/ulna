//! Entry point. Everything else is in the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    ulna_api::cli::run(std::env::args_os().skip(1))
}
