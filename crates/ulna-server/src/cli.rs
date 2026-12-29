//! The command line. Each command is a module below, except running the
//! server.

mod args;
mod check;
mod database;
mod hash_password;

use std::{ffi::OsString, process::ExitCode};

use self::args::{Command, USAGE};
use crate::server;

/// Runs the command that the arguments, without the program name, ask for.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = match args::parse(args) {
        Ok(Command::Run(path)) => server::run(path),
        Ok(Command::Check(path)) => check::run(&path),
        Ok(Command::Database { action, source }) => database::run(&action, &source),
        Ok(Command::HashPassword { nt }) => hash_password::run(nt),
        Ok(Command::Print(text)) => {
            println!("{text}");
            Ok(())
        }
        Err(message) => Err(format!("{message}\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna: {e}");
            ExitCode::FAILURE
        }
    }
}
