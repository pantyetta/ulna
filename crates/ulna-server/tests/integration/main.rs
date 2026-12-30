//! The real binary, driven by real packets, signals and clients.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod accounting;
mod authentication;
mod certificates;
mod clients;
mod database;
mod eap_peap;
mod eap_tls;
mod eap_ttls;
mod eapol;
mod health;
mod mac_authentication;
mod metrics;
mod migrations;
mod ms_chap;
mod radclient;
mod radsec;
mod reload;
mod requests;
mod server;
mod traces;
mod vlan;
