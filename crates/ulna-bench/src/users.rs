//! The users of the benchmark, for `COPY ulna_users (name, encrypted_password)`.

use std::io::Write;

use ulna_database::Keys;

use crate::{
    Result,
    scenario::{PASSWORD, user_name},
};

/// Takes how many, and the file with the key of the server.
pub fn print(mut args: impl Iterator<Item = String>) -> Result<()> {
    let (Some(count), Some(key_file), None) = (args.next(), args.next(), args.next()) else {
        return Err("users needs NUMBER and KEY FILE".into());
    };
    let keys = Keys::parse(&std::fs::read(key_file)?)?;
    let mut out = std::io::stdout().lock();
    for number in 0..count.parse()? {
        let name = user_name(number);
        writeln!(out, "{name}\t{}", keys.encrypt_password(&name, PASSWORD)?)?;
    }
    Ok(())
}
