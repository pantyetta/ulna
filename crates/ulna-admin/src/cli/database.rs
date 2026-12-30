//! `database`: the versions of the tables.

use std::error::Error;

use super::args::DatabaseAction;
use crate::store::{LATEST, Store};

pub async fn run(store: &Store, action: &DatabaseAction) -> Result<(), Box<dyn Error>> {
    match *action {
        DatabaseAction::Status => {
            println!("current version: {}", store.version().await?);
            println!("latest version:  {LATEST}");
        }
        DatabaseAction::Migrate {
            to,
            allow_data_loss,
        } => {
            let (before, after) = store.migrate(to, allow_data_loss).await?;
            if before == after {
                println!("already at version {after}");
            } else {
                println!("migrated from version {before} to {after}");
            }
        }
    }
    Ok(())
}
