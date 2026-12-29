//! The real `ulna-api` and `ulna` with a real PostgreSQL. Run with
//! `mise run test-database`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod api;
mod authentication;
mod clients;
mod devices;
mod lifecycle;
mod program;
mod sessions;
mod telemetry;
mod users;
