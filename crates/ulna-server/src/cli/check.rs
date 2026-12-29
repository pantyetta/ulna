//! `--check`: validates the configuration.

use std::{error::Error, path::Path};

use crate::config::Config;

pub fn run(path: &Path) -> Result<(), Box<dyn Error>> {
    for warning in Config::load(path)?.warnings() {
        eprintln!("warning: {warning}");
    }
    println!("{}: OK", path.display());
    Ok(())
}
