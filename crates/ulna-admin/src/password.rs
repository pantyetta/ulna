//! Passwords of administrators. Argon2 is slow and large on purpose, so only
//! a limited number runs at once, and not on the network threads.

use std::sync::Arc;

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::Instrument;
use zeroize::Zeroizing;

use crate::error::ApiError;

const SHORTEST: usize = 12;

pub fn is_long_enough(password: &str) -> bool {
    password.chars().count() >= SHORTEST
}

pub fn hash(password: &str) -> Result<String, String> {
    if !is_long_enough(password) {
        return Err(format!("the password needs at least {SHORTEST} characters"));
    }
    make(password)
}

fn make(password: &str) -> Result<String, String> {
    let hash = Argon2::default().hash_password(password.as_bytes());
    let hash: PasswordHash = hash.map_err(|e| format!("cannot hash the password: {e}"))?;
    Ok(hash.to_string())
}

pub struct Passwords {
    slots: Arc<Semaphore>,
    /// For names that do not exist, which must take as long as the others.
    nobody: String,
}

impl Passwords {
    pub fn new() -> Result<Self, String> {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Ok(Self {
            slots: Arc::new(Semaphore::new(cpus)),
            nobody: make("nobody")?,
        })
    }

    pub async fn matches(
        &self,
        password: Zeroizing<String>,
        hash: Option<String>,
    ) -> Result<bool, ApiError> {
        let exists = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.nobody.clone());
        let slot = self.slot().await?;
        let span = tracing::info_span!("password.verify");
        let matches = tokio::task::spawn_blocking(move || {
            // Held until the work ends, even if the request is abandoned.
            let _slot = slot;
            let _entered = span.entered();
            let hash = PasswordHash::new(&hash).ok()?;
            let result = Argon2::default().verify_password(password.as_bytes(), &hash);
            Some(result.is_ok())
        });
        match matches.await {
            Ok(Some(matches)) => Ok(matches && exists),
            _ => {
                tracing::error!("cannot check a password: the stored hash is not valid");
                Err(ApiError::Internal)
            }
        }
    }

    pub async fn hash(&self, password: Zeroizing<String>) -> Result<String, ApiError> {
        let slot = self.slot().await?;
        let span = tracing::info_span!("password.hash");
        let hash = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let _entered = span.entered();
            hash(&password)
        });
        match hash.await {
            Ok(Ok(hash)) => Ok(hash),
            _ => {
                tracing::error!("cannot hash a password");
                Err(ApiError::Internal)
            }
        }
    }

    async fn slot(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        let slots = Arc::clone(&self.slots);
        match Arc::clone(&slots).try_acquire_owned() {
            Ok(slot) => Ok(slot),
            // Only seen in a trace when there is a wait: more CPUs would help.
            Err(_) => slots
                .acquire_owned()
                .instrument(tracing::info_span!("password.wait"))
                .await
                .map_err(|_| ApiError::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_right_password_of_someone_who_exists() {
        let passwords = Passwords::new().unwrap();
        let matches = async |password: &str, hash: Option<&str>| {
            let password = Zeroizing::new(password.to_owned());
            passwords.matches(password, hash.map(str::to_owned)).await
        };
        let stored = hash("correct horse").unwrap();
        assert!(matches("correct horse", Some(&stored)).await.unwrap());
        assert!(!matches("correct horsE", Some(&stored)).await.unwrap());
        assert!(!matches("nobody", None).await.unwrap());
        assert!(matches("x", Some("md5:abc")).await.is_err());
        assert!(hash("short").is_err());
    }
}
