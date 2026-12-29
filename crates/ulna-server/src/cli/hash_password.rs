//! `hash-password`: makes the hashes for the configuration.

use std::{
    error::Error,
    io::{self, IsTerminal},
};

use zeroize::Zeroizing;

pub fn run(nt: bool) -> Result<(), Box<dyn Error>> {
    let password = read_password()?;
    let password = password.trim_end_matches(['\r', '\n']);
    let hash = if nt {
        ulna_auth::nt_hash(password).ok_or("the password is empty")?
    } else {
        ulna_auth::hash_password(password.as_bytes())?
    };
    println!("{hash}");
    Ok(())
}

/// Hides what is typed at a terminal; otherwise reads one line.
fn read_password() -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password("Password: ").map(Zeroizing::new);
    }
    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    Ok(line)
}
