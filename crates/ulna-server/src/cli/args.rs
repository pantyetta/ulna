//! Reading the arguments.

use std::{ffi::OsString, path::PathBuf};

const DEFAULT_CONFIG: &str = "/etc/ulna/ulna.toml";

pub const USAGE: &str = "\
Usage: ulna [--config FILE] [--check]
       ulna hash-password [--nt]

  --config FILE  configuration file (default: /etc/ulna/ulna.toml)
  --check        validate the configuration and exit
  --version      print the version and exit
  --help         print this help and exit

  hash-password  read a password and print its hash for the configuration:
                 password_hash, or with --nt the weak nt_hash that PEAP needs";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Print(String),
    HashPassword { nt: bool },
}

pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut check = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => path = args.next().ok_or("--config needs a file")?.into(),
            Some("--check") => check = true,
            Some("--version") => {
                return Ok(Command::Print(
                    concat!("ulna ", env!("CARGO_PKG_VERSION")).into(),
                ));
            }
            Some("hash-password") => {
                return match args.next() {
                    None => Ok(Command::HashPassword { nt: false }),
                    Some(arg) if arg == "--nt" => Ok(Command::HashPassword { nt: true }),
                    Some(arg) => Err(format!("unknown argument {arg:?}")),
                };
            }
            Some("--help") => return Ok(Command::Print(USAGE.into())),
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

    fn parsed(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(OsString::from))
    }

    #[test]
    fn commands() {
        for (line, expected) in [
            ("", Command::Run(DEFAULT_CONFIG.into())),
            ("--config a.toml", Command::Run("a.toml".into())),
            ("--check", Command::Check(DEFAULT_CONFIG.into())),
            ("--check --config a.toml", Command::Check("a.toml".into())),
            ("--config a.toml --check", Command::Check("a.toml".into())),
            ("hash-password", Command::HashPassword { nt: false }),
            ("hash-password --nt", Command::HashPassword { nt: true }),
            ("--help", Command::Print(USAGE.into())),
        ] {
            assert_eq!(parsed(line), Ok(expected), "{line}");
        }
    }

    #[test]
    fn mistakes_are_reported() {
        for (line, expected) in [
            ("--config", "needs a file"),
            ("--chekc", "--chekc"),
            ("a.toml", "a.toml"),
            ("hash-password secret", "secret"),
        ] {
            assert!(parsed(line).unwrap_err().contains(expected), "{line}");
        }
    }
}
