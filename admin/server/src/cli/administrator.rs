//! `administrator`: who may log in.

use std::error::Error;

use super::{args::AdministratorAction, prompt::read_hidden};
use crate::{password, store::Store};

/// With the hash of the password in place of the password.
pub struct Prepared {
    action: AdministratorAction,
    hash: String,
}

pub fn prepare(action: AdministratorAction) -> Result<Prepared, Box<dyn Error>> {
    use AdministratorAction::{Add, SetPassword};
    let hash = if matches!(action, Add(_) | SetPassword(_)) {
        password::hash(&read_hidden("Password: ")?)?
    } else {
        String::new()
    };
    Ok(Prepared { action, hash })
}

pub async fn run(store: &Store, prepared: &Prepared) -> Result<(), Box<dyn Error>> {
    let hash = &prepared.hash;
    match &prepared.action {
        AdministratorAction::List => {
            for name in store.administrators().await? {
                println!("{name}");
            }
        }
        AdministratorAction::Add(name) => {
            store.add_administrator(name, hash).await?;
            println!("added {name}");
        }
        AdministratorAction::SetPassword(name) => {
            store.set_password(name, hash).await?;
            println!("changed the password of {name}");
        }
        AdministratorAction::Remove(name) => {
            store.remove_administrator(name).await?;
            println!("removed {name}");
        }
    }
    Ok(())
}
