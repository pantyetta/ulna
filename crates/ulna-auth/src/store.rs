//! Where credentials come from. Each source is a module below.

mod memory;

pub use self::memory::StaticStore;
use crate::Credential;

/// The store could not answer. This is not the same as an unknown user: the
/// request gets no reply, so that the client can try another server.
#[derive(Debug, thiserror::Error)]
#[error("user store unavailable: {0}")]
pub struct StoreError(pub String);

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
