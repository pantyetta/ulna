//! PAP and CHAP.

use std::sync::Arc;

use argon2::{
    Argon2,
    password_hash::{self, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use md5::{Digest, Md5};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use ulna_proto::{AttributeType, decrypt_user_password};
use zeroize::Zeroizing;

use crate::{
    AccessRequest, Credential, CredentialStore, Decision, Method, Outcome, Reason, ReplyAttributes,
    StoreError,
};

/// RFC 2865 section 5.40: the attribute is at least 7 octets long.
const MIN_CHAP_CHALLENGE: usize = 5;

/// Checks passwords, limiting how many hashes are computed at once.
#[derive(Debug)]
pub struct PasswordAuthenticator {
    hashing: Arc<Semaphore>,
}

impl Default for PasswordAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordAuthenticator {
    /// Allows one hash per CPU: each also needs about 19 MiB.
    #[must_use]
    pub fn new() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            hashing: Arc::new(Semaphore::new(cpus)),
        }
    }

    pub async fn authenticate<S: CredentialStore>(
        &self,
        store: &S,
        request: &AccessRequest<'_>,
    ) -> Result<Decision, StoreError> {
        let attributes = &request.attributes;
        // RFC 3579 section 3.1: a server without EAP support rejects it.
        if attributes.contains(AttributeType::EAP_MESSAGE) {
            return Ok(Decision::reject(Method::Eap, Reason::UnsupportedMethod));
        }
        let mut pap = attributes.all(AttributeType::USER_PASSWORD);
        let mut chap = attributes.all(AttributeType::CHAP_PASSWORD);
        let (method, reason) = match (pap.next(), chap.next()) {
            _ if pap.next().is_some() || chap.next().is_some() => {
                (Method::None, Reason::AmbiguousCredentials)
            }
            (Some(_), Some(_)) => (Method::None, Reason::AmbiguousCredentials),
            (None, None) => (Method::None, Reason::NoCredentials),
            (Some(hidden), None) => (Method::Pap, self.pap(store, request, hidden).await?),
            (None, Some(response)) => (Method::Chap, chap_check(store, request, response).await?),
        };
        Ok(match reason {
            Reason::Ok => Decision {
                outcome: Outcome::Accept(ReplyAttributes::new()),
                method,
                reason,
            },
            _ => Decision::reject(method, reason),
        })
    }

    async fn pap<S: CredentialStore>(
        &self,
        store: &S,
        request: &AccessRequest<'_>,
        hidden: &[u8],
    ) -> Result<Reason, StoreError> {
        let Some(user) = request.attributes.first(AttributeType::USER_NAME) else {
            return Ok(Reason::NoUserName);
        };
        let Ok(password) = decrypt_user_password(hidden, request.secret, request.authenticator)
        else {
            return Ok(Reason::MalformedCredentials);
        };
        let credential = store.lookup(user).await?;
        let known = credential.is_some();
        let Some(credential) = credential.or_else(|| store.decoy()) else {
            return Ok(Reason::UnknownUser);
        };
        let matches = match credential {
            Credential::Cleartext(expected) => expected.expose_secret().ct_eq(&password).into(),
            Credential::PasswordHash(hash) => self.verify_hash(password, hash).await?,
        };
        Ok(match (known, matches) {
            (false, _) => Reason::UnknownUser,
            (true, true) => Reason::Ok,
            (true, false) => Reason::WrongPassword,
        })
    }

    async fn verify_hash(
        &self,
        password: Zeroizing<Vec<u8>>,
        hash: Arc<PasswordHash>,
    ) -> Result<bool, StoreError> {
        let failed = |e: &dyn std::fmt::Display| StoreError(format!("cannot check a hash: {e}"));
        let permit = Arc::clone(&self.hashing)
            .acquire_owned()
            .await
            .map_err(|e| failed(&e))?;
        tokio::task::spawn_blocking(move || {
            // Held until the work ends, even if the request is abandoned.
            let _permit = permit;
            Argon2::default().verify_password(&password, &*hash).is_ok()
        })
        .await
        .map_err(|e| failed(&e))
    }
}

async fn chap_check<S: CredentialStore>(
    store: &S,
    request: &AccessRequest<'_>,
    chap_password: &[u8],
) -> Result<Reason, StoreError> {
    let Some(user) = request.attributes.first(AttributeType::USER_NAME) else {
        return Ok(Reason::NoUserName);
    };
    let challenge = match request.attributes.first(AttributeType::CHAP_CHALLENGE) {
        Some(c) if c.len() < MIN_CHAP_CHALLENGE => return Ok(Reason::MalformedCredentials),
        Some(c) => c,
        None => request.authenticator,
    };
    let Some((identifier, response)) = chap_password
        .split_at_checked(1)
        .filter(|(_, r)| r.len() == 16)
    else {
        return Ok(Reason::MalformedCredentials);
    };
    Ok(match store.lookup(user).await? {
        None => Reason::UnknownUser,
        // RFC 2865 section 2.2: reject.
        Some(Credential::PasswordHash(_)) => Reason::CleartextRequired,
        Some(Credential::Cleartext(password)) => {
            let expected = Md5::new()
                .chain_update(identifier)
                .chain_update(password.expose_secret())
                .chain_update(challenge)
                .finalize();
            if expected.as_slice().ct_eq(response).into() {
                Reason::Ok
            } else {
                Reason::WrongPassword
            }
        }
    })
}

/// Hashes a password for [`Credential::password_hash`].
pub fn hash_password(password: &[u8]) -> Result<String, password_hash::Error> {
    if password.is_empty() {
        return Err(password_hash::Error::PasswordInvalid);
    }
    let hash: PasswordHash = Argon2::default().hash_password(password)?;
    Ok(hash.to_string())
}
