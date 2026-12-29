//! Making what the database keeps instead of a password.

use ulna_database::admin::{NewPassword, PasswordKind};

use crate::{app::App, error::ApiError, request::Secret};

pub async fn store(
    app: &App,
    Secret(password): Secret,
    kind: PasswordKind,
) -> Result<NewPassword, ApiError> {
    let value = match kind {
        PasswordKind::Cleartext => password,
        PasswordKind::NtHash => ulna_auth::nt_hash(&password)
            .ok_or(ApiError::InvalidValue("the password is empty"))?
            .into(),
        PasswordKind::Hash => {
            // Each needs a CPU and about 19 MiB.
            let _permit = app
                .hashing
                .acquire()
                .await
                .map_err(|_| ApiError::Internal)?;
            let hash = move || ulna_auth::hash_password(password.as_bytes());
            let hash = tokio::task::spawn_blocking(hash).await;
            let hash = hash.map_err(|_| ApiError::Internal)?;
            hash.map_err(|_| ApiError::Internal)?.into()
        }
    };
    Ok(NewPassword { kind, value })
}
