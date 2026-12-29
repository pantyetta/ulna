//! What happens to requests before they reach their route.

mod authenticate;
mod trace;

pub use self::{authenticate::authenticate, trace::trace};
