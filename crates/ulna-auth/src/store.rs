//! Where users and devices come from. Each source is a module below.

mod memory;

pub use self::memory::{Devices, StaticStore};
use crate::{Credential, MacAddress, VlanId};

#[derive(Debug, Clone)]
pub struct User {
    pub credential: Credential,
    pub vlan: Option<VlanId>,
}

impl From<Credential> for User {
    fn from(credential: Credential) -> Self {
        Self {
            credential,
            vlan: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Device {
    pub vlan: Option<VlanId>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// This is not the same as an unknown user: the request gets no reply, so
    /// that the client can try another server.
    #[error("user store unavailable: {0}")]
    Unavailable(String),
    /// Only this user or device is affected, so the request is refused. The store has
    /// logged what is wrong.
    #[error("the entry is not valid")]
    InvalidEntry,
}

pub trait CredentialStore: Send + Sync {
    /// `None` means that there is no such user.
    fn lookup(&self, user: &[u8]) -> impl Future<Output = Result<Option<User>, StoreError>> + Send;

    /// A credential to spend time on when the user does not exist, so that the
    /// delay does not tell. The result of checking it is ignored.
    fn decoy(&self) -> Option<Credential>;
}

/// Where the devices for MAC authentication come from.
pub trait DeviceStore: Send + Sync {
    /// `None` means that there is no such device.
    fn lookup(
        &self,
        device: MacAddress,
    ) -> impl Future<Output = Result<Option<Device>, StoreError>> + Send;
}
