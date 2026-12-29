//! EAP conversations (design 0006). No I/O and no clock.
//!
//! [`Session::start`] takes the first EAP packet; every later response goes to
//! [`Session::respond`] until a [`Step`] ends the conversation. Checking a
//! password needs I/O, so [`Step::Authenticate`] leaves that to the caller.

mod inner;
mod md5_challenge;
mod method;
mod packet;
mod random;
mod refusal;
mod session;
mod stage;
mod tls;

pub use method::MethodConfig;
pub use session::{Config, Session, Step};
pub use stage::Stage;
pub use tls::{ClientFiles, ServerFiles, TlsConfigError};
