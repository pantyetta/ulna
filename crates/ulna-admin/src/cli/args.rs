//! What the arguments mean.

use std::{ffi::OsString, path::PathBuf};

const DEFAULT_CONFIG: &str = "/etc/ulna-admin/ulna-admin.toml";

pub const USAGE: &str = "\
Usage: ulna-admin [--config FILE] [--check]
       ulna-admin [--config FILE] database status
       ulna-admin [--config FILE] database migrate [--to VERSION] [--allow-data-loss]
       ulna-admin [--config FILE] administrator list
       ulna-admin [--config FILE] administrator add|set-password|remove NAME

  --config FILE  configuration file (default: /etc/ulna-admin/ulna-admin.toml)
  --check        validate the configuration and exit
  --version      print the version and exit
  --help         print this help and exit

  database       show or change the version of the tables
  administrator  who may log in; passwords come from standard input. A new
                 password, or removal, also ends open logins";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Database {
        config: PathBuf,
        action: DatabaseAction,
    },
    Administrator {
        config: PathBuf,
        action: AdministratorAction,
    },
    Print(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DatabaseAction {
    Status,
    Migrate {
        to: Option<i64>,
        allow_data_loss: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdministratorAction {
    List,
    Add(String),
    SetPassword(String),
    Remove(String),
}

pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let args = args
        .map(|arg| arg.into_string().map_err(|_| "an argument is not UTF-8"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut args = args.into_iter();
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut check = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config = args.next().ok_or("--config needs a file")?.into(),
            "--check" => check = true,
            "--version" => {
                let version = concat!("ulna-admin ", env!("CARGO_PKG_VERSION"));
                return Ok(Command::Print(version));
            }
            "--help" => return Ok(Command::Print(USAGE)),
            "database" if !check => {
                let action = database(args)?;
                return Ok(Command::Database { config, action });
            }
            "administrator" if !check => {
                let action = administrator(args)?;
                return Ok(Command::Administrator { config, action });
            }
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    Ok(if check {
        Command::Check(config)
    } else {
        Command::Run(config)
    })
}

fn database(mut args: impl Iterator<Item = String>) -> Result<DatabaseAction, String> {
    let action = args.next().ok_or("database needs status or migrate")?;
    let (mut to, mut allow_data_loss) = (None, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--to" if action == "migrate" => {
                let version = args.next().and_then(|version| version.parse().ok());
                to = Some(version.ok_or("--to needs a version")?);
            }
            "--allow-data-loss" if action == "migrate" => allow_data_loss = true,
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    match action.as_str() {
        "status" => Ok(DatabaseAction::Status),
        "migrate" => Ok(DatabaseAction::Migrate {
            to,
            allow_data_loss,
        }),
        _ => Err(format!("unknown command database {action:?}")),
    }
}

fn administrator(mut args: impl Iterator<Item = String>) -> Result<AdministratorAction, String> {
    let action = args.next().ok_or("administrator needs a command")?;
    let name = args.next();
    if let Some(arg) = args.next() {
        return Err(format!("unknown argument {arg:?}"));
    }
    match (action.as_str(), name) {
        ("list", None) => Ok(AdministratorAction::List),
        ("add", Some(name)) => Ok(AdministratorAction::Add(name)),
        ("set-password", Some(name)) => Ok(AdministratorAction::SetPassword(name)),
        ("remove", Some(name)) => Ok(AdministratorAction::Remove(name)),
        ("add" | "set-password" | "remove", None) => Err(format!("{action} needs a name")),
        _ => Err(format!("unknown command administrator {action:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        let parsed = |line: &str| parse(line.split_whitespace().map(OsString::from));
        assert_eq!(parsed(""), Ok(Command::Run(DEFAULT_CONFIG.into())));
        assert_eq!(parsed("--check --config a"), Ok(Command::Check("a".into())));
        assert_eq!(
            parsed("--config a database migrate --to 0 --allow-data-loss"),
            Ok(Command::Database {
                config: "a".into(),
                action: DatabaseAction::Migrate {
                    to: Some(0),
                    allow_data_loss: true
                }
            })
        );
        assert_eq!(
            parsed("administrator add alice"),
            Ok(Command::Administrator {
                config: DEFAULT_CONFIG.into(),
                action: AdministratorAction::Add("alice".into())
            })
        );
        for bad in [
            "--config",
            "run",
            "database",
            "database status --to 1",
            "database migrate --to x",
            "administrator add",
            "administrator add a b",
            "administrator list a",
        ] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
    }
}
