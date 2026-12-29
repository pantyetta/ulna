//! The command line.

use std::path::PathBuf;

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

pub enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Print(String),
    HashPassword { nt: bool },
}

pub fn parse_args() -> Result<Command, String> {
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut check = false;
    let mut args = std::env::args_os().skip(1);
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
