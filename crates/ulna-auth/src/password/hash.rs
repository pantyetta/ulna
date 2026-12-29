//! Argon2, which is slow and large on purpose, kept off the network threads.

use std::sync::Arc;

use argon2::{
    Argon2,
    password_hash::{self, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use tokio::sync::Semaphore;
use tracing::Instrument;
use zeroize::Zeroizing;

use crate::StoreError;

/// Checks passwords against hashes, a limited number at once.
#[derive(Debug)]
pub(super) struct HashChecker {
    slots: Arc<Semaphore>,
}

impl HashChecker {
    /// One hash per CPU: each also needs about 19 MiB.
    pub fn new() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            slots: Arc::new(Semaphore::new(cpus)),
        }
    }

    pub async fn matches(
        &self,
        password: Zeroizing<Vec<u8>>,
        hash: Arc<PasswordHash>,
    ) -> Result<bool, StoreError> {
        let failed = |e: &dyn std::fmt::Display| {
            StoreError::Unavailable(format!("cannot check a hash: {e}"))
        };
        let slots = Arc::clone(&self.slots);
        let permit = match Arc::clone(&slots).try_acquire_owned() {
            Ok(permit) => permit,
            // Only seen in a trace when there is a wait: more CPUs would help.
            Err(_) => slots
                .acquire_owned()
                .instrument(tracing::info_span!("password.wait"))
                .await
                .map_err(|e| failed(&e))?,
        };
        let span = tracing::info_span!("password.verify");
        tokio::task::spawn_blocking(move || {
            // Held until the work ends, even if the request is abandoned.
            let _permit = permit;
            let _entered = span.entered();
            Argon2::default().verify_password(&password, &*hash).is_ok()
        })
        .await
        .map_err(|e| failed(&e))
    }
}

/// Hashes a password for `Credential::password_hash`.
pub fn hash_password(password: &[u8]) -> Result<String, password_hash::Error> {
    if password.is_empty() {
        return Err(password_hash::Error::PasswordInvalid);
    }
    let hash: PasswordHash = Argon2::default().hash_password(password)?;
    Ok(hash.to_string())
}
