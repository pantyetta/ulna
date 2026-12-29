//! The command line.

use std::{error::Error, ffi::OsString, path::PathBuf, process::ExitCode};

use crate::{config::Config, server, tokens};

const DEFAULT_CONFIG: &str = "/etc/ulna-api/ulna-api.toml";

const USAGE: &str = "\
Usage: ulna-api [--config FILE] [--check]
       ulna-api new-token

  --config FILE  configuration file (default: /etc/ulna-api/ulna-api.toml)
  --check        validate the configuration and exit
  --version      print the version and exit
  --help         print this help and exit

  new-token      make a token for a program that uses the API, and the hash of
                 it for the configuration";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run(PathBuf),
    Check(PathBuf),
    NewToken,
    Print(&'static str),
}

/// Runs the command that the arguments, without the program name, ask for.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = match parse(args) {
        Ok(command) => execute(command),
        Err(message) => Err(format!("{message}\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna-api: {e}");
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
        Command::NewToken => {
            let (token, hash) = tokens::generate()?;
            println!("token (give it to the program; it is not shown again):");
            println!("  {}", token.as_str());
            println!("sha256 (for the configuration):\n  {hash}");
            Ok(())
        }
        Command::Print(text) => {
            println!("{text}");
            Ok(())
        }
    }
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut check = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => path = args.next().ok_or("--config needs a file")?.into(),
            Some("--check") => check = true,
            Some("new-token") => return Ok(Command::NewToken),
            Some("--version") => {
                return Ok(Command::Print(concat!(
                    "ulna-api ",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            Some("--help") => return Ok(Command::Print(USAGE)),
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    Ok(if check {
        Command::Check(path)
    } else {
        Command::Run(path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        let parsed = |line: &str| parse(line.split_whitespace().map(OsString::from));
        assert_eq!(parsed(""), Ok(Command::Run(DEFAULT_CONFIG.into())));
        assert_eq!(parsed("--check --config a"), Ok(Command::Check("a".into())));
        assert_eq!(parsed("new-token"), Ok(Command::NewToken));
        assert!(parsed("--config").is_err());
        assert!(parsed("run").is_err());
    }
}
