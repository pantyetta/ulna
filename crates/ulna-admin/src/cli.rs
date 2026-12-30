//! The command line.

mod administrator;
mod args;
mod database;
mod prompt;

use std::{error::Error, ffi::OsString, path::Path, process::ExitCode};

use self::args::{Command, USAGE, parse};
use crate::{
    config::Config,
    server,
    store::{self, Store},
};

/// Runs the command that the arguments, without the program name, ask for.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = match parse(args) {
        Ok(command) => execute(command),
        Err(message) => Err(format!("{message}\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna-admin: {e}");
            ExitCode::FAILURE
        }
    }
}

fn execute(command: Command) -> Result<(), Box<dyn Error>> {
    match command {
        Command::Run(path) => server::run(Config::load(&path)?),
        Command::Check(path) => {
            Config::load(&path)?;
            println!("{}: OK", path.display());
            Ok(())
        }
        Command::Database { config, action } => {
            with_store(&config, async |store| database::run(&store, &action).await)
        }
        Command::Administrator { config, action } => {
            // Asked for before connecting, so that nobody waits at a prompt
            // for an error.
            let prepared = administrator::prepare(action)?;
            with_store(&config, async |store| {
                administrator::run(&store, &prepared).await
            })
        }
        Command::Version => {
            println!("ulna-admin {}", crate::VERSION);
            Ok(())
        }
        Command::Print(text) => {
            println!("{text}");
            Ok(())
        }
    }
}

fn with_store(
    config: &Path,
    work: impl AsyncFnOnce(Store) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let options: store::Options = Config::load_database(config)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { work(Store::open_patiently(options)).await })
}
