//! What happens to requests before they reach their route.

mod authenticate;
mod observe;
mod protect;

pub use self::{
    authenticate::authenticate,
    observe::observe,
    protect::{protect, same_origin},
};
