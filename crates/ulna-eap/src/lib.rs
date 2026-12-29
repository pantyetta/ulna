//! EAP conversations (design 0006). No I/O and no clock.
//!
//! [`Session::start`] takes the first EAP packet; every later response goes to
//! [`Session::respond`] until a [`Step`] ends the conversation.

mod eap_tls;
mod packet;
mod session;
mod tls;
mod tls_config;

pub use session::{Config, FailureReason, Session, Step};
pub use tls_config::{TlsConfig, TlsConfigError, TlsFiles};
