use std::process::ExitCode;

fn main() -> ExitCode {
    ulna_server::cli::run(std::env::args_os().skip(1))
}
