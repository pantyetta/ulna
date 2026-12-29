//! The real binary, driven by real packets, signals and clients.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod authentication;
mod eap_peap;
mod eap_tls;
mod eap_ttls;
mod eapol;
mod reload;
mod requests;
mod server;
mod traces;
