//! The RADIUS server: command line, configuration, packet processing and
//! lifecycle.

mod class;
pub mod cli;
mod clients;
mod config;
mod directory;
mod eap;
mod expiry;
mod health;
mod listener;
mod open_sessions;
mod pipeline;
mod retention;
mod server;
mod shared;

/// Each program has versions of its own, which the release gives to the build.
const VERSION: &str = match option_env!("ULNA_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
