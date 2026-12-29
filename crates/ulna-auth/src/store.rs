//! Where users and devices come from. Each source is a module below.

mod memory;

pub use self::memory::{Devices, StaticStore};
use crate::{Credential, MacAddress};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// This is not the same as an unknown user: the request gets no reply, so
    /// that the client can try another server.
    #[error("user store unavailable: {0}")]
    Unavailable(String),
    /// Only this user is affected, so the request is refused. The store has
    /// logged what is wrong.
    #[error("the entry of the user is not valid")]
    InvalidEntry,
}

pub trait CredentialStore: Send + Sync {
    /// `None` means that there is no such user.
    fn lookup(
        &self,
        user: &[u8],
    ) -> impl Future<Output = Result<Option<Credential>, StoreError>> + Send;

    /// A credential to spend time on when the user does not exist, so that the
    /// delay does not tell. The result of checking it is ignored.
    fn decoy(&self) -> Option<Credential>;
}

/// Where the devices for MAC authentication come from.
pub trait DeviceStore: Send + Sync {
    fn contains(&self, device: MacAddress)
    -> impl Future<Output = Result<bool, StoreError>> + Send;
}
