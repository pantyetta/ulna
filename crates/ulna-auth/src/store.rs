//! Where users and devices come from. Each source is a module below.

mod memory;

use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};

pub use self::memory::{Devices, StaticStore};
use crate::{MacAddress, VlanId};

/// Never empty.
#[derive(Debug, Clone)]
pub struct Password(Arc<SecretString>);

impl Password {
    #[must_use]
    pub fn new(password: &str) -> Option<Self> {
        (!password.is_empty()).then(|| Self(Arc::new(password.into())))
    }

    pub(crate) fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub password: Password,
    pub vlan: Option<VlanId>,
}

impl From<Password> for User {
    fn from(password: Password) -> Self {
        Self {
            password,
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
}

/// Where the devices for MAC authentication come from.
pub trait DeviceStore: Send + Sync {
    /// `None` means that there is no such device.
    fn lookup(
        &self,
        device: MacAddress,
    ) -> impl Future<Output = Result<Option<Device>, StoreError>> + Send;
}
