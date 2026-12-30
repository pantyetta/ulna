//! Argon2, which is slow and large on purpose, kept off the network threads.

use std::sync::Arc;

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{
        self, PasswordHasher,
        phc::{Output, PasswordHash},
    },
};
use tokio::sync::Semaphore;
use tracing::Instrument;
use zeroize::Zeroizing;

use super::workspace::Workspaces;
use crate::StoreError;

/// Checks passwords against hashes, a limited number at once.
#[derive(Debug)]
pub(super) struct HashChecker {
    slots: Arc<Semaphore>,
    workspaces: Arc<Workspaces>,
}

impl HashChecker {
    /// One hash per CPU: each also needs about 19 MiB.
    pub fn new() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            slots: Arc::new(Semaphore::new(cpus)),
            workspaces: Arc::default(),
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
        let workspaces = Arc::clone(&self.workspaces);
        let span = tracing::info_span!("password.verify");
        tokio::task::spawn_blocking(move || {
            // Held until the work ends, even if the request is abandoned.
            let _permit = permit;
            let _entered = span.entered();
            verify(&password, &hash, &workspaces).is_ok()
        })
        .await
        .map_err(|e| failed(&e))
    }
}

/// What `PasswordVerifier` does, but in memory of ours.
fn verify(
    password: &[u8],
    hash: &PasswordHash,
    workspaces: &Workspaces,
) -> Result<(), password_hash::Error> {
    let wrong = password_hash::Error::PasswordInvalid;
    let (Some(salt), Some(expected)) = (&hash.salt, &hash.hash) else {
        return Err(wrong);
    };
    let algorithm = Algorithm::try_from(hash.algorithm.as_str())?;
    let version = hash.version.map(Version::try_from).transpose()?;
    let params = Params::try_from(hash)?;
    let blocks = params.block_count();
    let argon2 = Argon2::new(algorithm, version.unwrap_or_default(), params);

    let mut buffer = [0; Output::MAX_LENGTH];
    let output = (buffer.get_mut(..expected.len())).ok_or(password_hash::Error::OutputSize)?;
    let mut workspace = workspaces.get();
    argon2.hash_password_into_with_memory(password, salt, output, workspace.blocks(blocks))?;
    // `Output` compares in constant time.
    if Output::new(output)? == *expected {
        Ok(())
    } else {
        Err(wrong)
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

#[cfg(test)]
mod tests {
    use argon2::{CustomizedPasswordHasher, PasswordVerifier};

    use super::*;

    /// Also hashes that other programs made, one after another in the same memory.
    #[test]
    fn agrees_with_the_library() {
        let workspaces = Workspaces::default();
        let _busy = workspaces.get();
        for algorithm in ["argon2id", "argon2i", "argon2d"] {
            for version in [0x10, 0x13] {
                for (memory, passes, lanes, length) in
                    [(64, 1, 1, 32), (256, 3, 4, 16), (32, 2, 1, 64)]
                {
                    let params = Params::new(memory, passes, lanes, Some(length)).unwrap();
                    let hash: PasswordHash = Argon2::default()
                        .hash_password_customized(
                            b"wonderland",
                            b"example-salt",
                            Some(algorithm),
                            Some(version),
                            params,
                        )
                        .unwrap();
                    for password in [&b"wonderland"[..], b"wrong", b""] {
                        assert_eq!(
                            verify(password, &hash, &workspaces),
                            Argon2::default().verify_password(password, &hash),
                            "{hash}"
                        );
                    }
                    assert!(verify(b"wonderland", &hash, &workspaces).is_ok(), "{hash}");
                }
            }
        }
    }
}
