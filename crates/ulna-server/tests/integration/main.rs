//! The real binary, driven by real packets, signals and clients.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod authentication;
mod eap_tls;
mod reload;
mod requests;
mod server;
