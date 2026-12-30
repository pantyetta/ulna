//! The management API (design 0015): changes the users, devices and clients in
//! the database that ulna reads.

mod actor;
mod app;
pub mod cli;
mod config;
mod error;
mod middleware;
mod request;
mod response;
mod routes;
mod server;
mod tls;
mod tokens;

/// Each program has versions of its own, which the release gives to the build.
const VERSION: &str = match option_env!("ULNA_API_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
