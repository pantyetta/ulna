//! What happens to requests before they reach their route.

mod authenticate;
mod observe;

pub use self::{authenticate::authenticate, observe::observe};
