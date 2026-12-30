//! The management service of ulna (design 0019): the pages, and the API behind
//! them. Changes go to ulna-api; what only administrators need is kept here.

mod actor;
mod app;
pub mod cli;
mod config;
mod cookie;
mod error;
mod middleware;
mod password;
mod request;
mod routes;
mod server;
mod store;
mod telemetry;
mod tls;
mod ulna_api;
mod web;

/// Each program has versions of its own, which the release gives to the build.
const VERSION: &str = match option_env!("ULNA_ADMIN_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
