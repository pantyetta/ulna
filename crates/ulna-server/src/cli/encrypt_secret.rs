//! `encrypt-secret`: makes the shared secrets for the database.

use std::{error::Error, path::Path};

use zeroize::Zeroizing;

use super::prompt::read_hidden;
use crate::clients::Keys;

pub fn run(name: &str, key_file: &Path) -> Result<(), Box<dyn Error>> {
    let keys = std::fs::read(key_file)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {}: {e}", key_file.display()))?;
    let keys = Keys::parse(&keys).map_err(|e| format!("{}: {e}", key_file.display()))?;
    let secret = read_hidden("Shared secret: ")?;
    if secret.is_empty() {
        return Err("the secret is empty".into());
    }
    println!("{}", keys.encrypt(name, secret.as_bytes())?);
    Ok(())
}
