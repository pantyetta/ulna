//! Reading the arguments.

use std::{ffi::OsString, path::PathBuf};

const DEFAULT_CONFIG: &str = "/etc/ulna/ulna.toml";

pub const USAGE: &str = "\
Usage: ulna [--config FILE] [--check]
       ulna hash-password [--nt]
       ulna encrypt-secret --name NAME --key-file FILE
       ulna database status [--config FILE | --url-file FILE]
       ulna database migrate [--config FILE | --url-file FILE]
                             [--to VERSION] [--allow-data-loss]
       ulna database prune-sessions --days DAYS [--config FILE | --url-file FILE]

  --config FILE  configuration file (default: /etc/ulna/ulna.toml)
  --check        validate the configuration and exit
  --version      print the version and exit
  --help         print this help and exit

  hash-password  read a password and print its hash for the configuration:
                 password_hash, or with --nt the weak nt_hash that PEAP needs

  encrypt-secret read the shared secret of a client and print it encrypted for
                 the database, with the key of database.clients_key_file

  database       show the version of the tables, or create and change them
  prune-sessions delete connections that ended more than so many days ago
  --url-file     file with the URL of the database, for a role that may change
                 tables (default: the database of the configuration)
  --to           go to this version instead of the latest
  --allow-data-loss
                 needed to go back to an older version";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Print(String),
    HashPassword {
        nt: bool,
    },
    EncryptSecret {
        name: String,
        key_file: PathBuf,
    },
    Database {
        action: DatabaseAction,
        source: DatabaseSource,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum DatabaseAction {
    Status,
    Migrate {
        to: Option<i64>,
        allow_data_loss: bool,
    },
    PruneSessions {
        days: i32,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum DatabaseSource {
    Config(PathBuf),
    UrlFile(PathBuf),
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
            Some("encrypt-secret") => return parse_encrypt_secret(args),
            Some("database") => return parse_database(args),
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

fn parse_encrypt_secret(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let (mut name, mut key_file) = (None, None);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--name") => name = args.next().and_then(|n| n.into_string().ok()),
            Some("--key-file") => key_file = args.next(),
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    Ok(Command::EncryptSecret {
        name: name.ok_or("encrypt-secret needs --name NAME")?,
        key_file: key_file
            .ok_or("encrypt-secret needs --key-file FILE")?
            .into(),
    })
}

fn parse_database(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut action = match args.next() {
        Some(arg) if arg == "status" => DatabaseAction::Status,
        Some(arg) if arg == "migrate" => DatabaseAction::Migrate {
            to: None,
            allow_data_loss: false,
        },
        Some(arg) if arg == "prune-sessions" => DatabaseAction::PruneSessions { days: 0 },
        _ => return Err("database needs status, migrate or prune-sessions".into()),
    };
    let mut source = None;
    while let Some(arg) = args.next() {
        match (arg.to_str(), &mut action) {
            (Some(name @ ("--config" | "--url-file")), _) => {
                let file = args.next().ok_or(format!("{name} needs a file"))?.into();
                let chosen = if name == "--config" {
                    DatabaseSource::Config(file)
                } else {
                    DatabaseSource::UrlFile(file)
                };
                if source.replace(chosen).is_some() {
                    return Err("give only one --config or --url-file".into());
                }
            }
            (Some("--to"), DatabaseAction::Migrate { to, .. }) => {
                let version = args.next().and_then(|v| v.to_str()?.parse().ok());
                *to = Some(version.ok_or("--to needs a version number")?);
            }
            (
                Some("--allow-data-loss"),
                DatabaseAction::Migrate {
                    allow_data_loss, ..
                },
            ) => *allow_data_loss = true,
            (Some("--days"), DatabaseAction::PruneSessions { days }) => {
                let number = args.next().and_then(|v| v.to_str()?.parse().ok());
                // More than a hundred years is a mistake, less than one day too.
                *days = number
                    .filter(|n| (1..=36_500).contains(n))
                    .ok_or("--days needs a number from 1 to 36500")?;
            }
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    if action == (DatabaseAction::PruneSessions { days: 0 }) {
        return Err("prune-sessions needs --days DAYS".into());
    }
    Ok(Command::Database {
        action,
        source: source.unwrap_or_else(|| DatabaseSource::Config(DEFAULT_CONFIG.into())),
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
            (
                "encrypt-secret --name a --key-file k",
                Command::EncryptSecret {
                    name: "a".into(),
                    key_file: "k".into(),
                },
            ),
            ("--help", Command::Print(USAGE.into())),
        ] {
            assert_eq!(parsed(line), Ok(expected), "{line}");
        }
    }

    #[test]
    fn database_commands() {
        let migrate = |to, allow_data_loss| DatabaseAction::Migrate {
            to,
            allow_data_loss,
        };
        let config = |path: &str| DatabaseSource::Config(path.into());
        for (line, action, source) in [
            ("status", DatabaseAction::Status, config(DEFAULT_CONFIG)),
            ("migrate --config a", migrate(None, false), config("a")),
            (
                "migrate --to 1 --allow-data-loss --url-file u",
                migrate(Some(1), true),
                DatabaseSource::UrlFile("u".into()),
            ),
            (
                "prune-sessions --days 90 --config a",
                DatabaseAction::PruneSessions { days: 90 },
                config("a"),
            ),
        ] {
            let expected = Command::Database { action, source };
            assert_eq!(parsed(&format!("database {line}")), Ok(expected), "{line}");
        }
    }

    #[test]
    fn mistakes_are_reported() {
        for (line, expected) in [
            ("--config", "needs a file"),
            ("--chekc", "--chekc"),
            ("a.toml", "a.toml"),
            ("hash-password secret", "secret"),
            ("encrypt-secret --key-file k", "--name"),
            ("encrypt-secret --name a", "--key-file"),
            ("encrypt-secret s3cret", "unknown argument"),
            ("database", "status, migrate"),
            ("database drop", "status, migrate"),
            ("database prune-sessions", "needs --days"),
            ("database prune-sessions --days 0", "from 1"),
            ("database status --days 1", "--days"),
            ("database status --to 1", "--to"),
            ("database migrate --to latest", "version number"),
            ("database migrate --config a --url-file b", "only one"),
        ] {
            assert!(parsed(line).unwrap_err().contains(expected), "{line}");
        }
    }
}
