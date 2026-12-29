//! `hash-password`: makes the hashes for the configuration.

use std::error::Error;

use super::prompt::read_hidden;

pub fn run(nt: bool) -> Result<(), Box<dyn Error>> {
    let password = read_hidden("Password: ")?;
    let hash = if nt {
        ulna_auth::nt_hash(&password).ok_or("the password is empty")?
    } else {
        ulna_auth::hash_password(password.as_bytes())?
    };
    println!("{hash}");
    Ok(())
}
