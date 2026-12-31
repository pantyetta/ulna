//! `database`: the versions of the tables, and what is too old in them.

use std::{error::Error, num::NonZeroU32, path::Path, time::Duration};

use ulna_database::{Database, Options};
use zeroize::Zeroizing;

use super::args::{DatabaseAction, DatabaseSource};
use crate::config::Config;

const TIMEOUT: Duration = Duration::from_secs(10);

pub fn run(action: &DatabaseAction, source: &DatabaseSource) -> Result<(), Box<dyn Error>> {
    let database = open(source)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(act(action, &database))
}

fn open(source: &DatabaseSource) -> Result<Database, Box<dyn Error>> {
    match source {
        DatabaseSource::Config(path) => Config::load(path)?
            .directory
            .database
            .ok_or_else(|| format!("{}: there is no [database]", path.display()).into()),
        DatabaseSource::UrlFile(path) => from_url_file(path),
    }
}

fn from_url_file(path: &Path) -> Result<Database, Box<dyn Error>> {
    let url = std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let database = Database::new(&Options {
        url: url.trim_end().into(),
        max_connections: NonZeroU32::MIN,
        timeout: TIMEOUT,
        keys: None,
    });
    Ok(database.map_err(|e| format!("{}: {e}", path.display()))?)
}

async fn act(action: &DatabaseAction, database: &Database) -> Result<(), Box<dyn Error>> {
    match *action {
        DatabaseAction::Status => {
            let versions = database.versions().await?;
            println!("current version: {}", versions.current);
            println!("latest version:  {}", versions.latest);
        }
        DatabaseAction::Migrate {
            to,
            allow_data_loss,
        } => {
            let (before, after) = database.migrate(to, allow_data_loss).await?;
            if before == after {
                println!("already at version {after}");
            } else {
                println!("migrated from version {before} to {after}");
            }
        }
        DatabaseAction::PruneSessions { days } => {
            let mut total = 0;
            loop {
                let deleted = database.prune_sessions(days).await?;
                if deleted == 0 {
                    break;
                }
                total += deleted;
            }
            println!("deleted {total} connections");
        }
    }
    Ok(())
}
