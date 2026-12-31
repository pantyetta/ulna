//! Who may log in. Only the command line changes them, except that everyone can
//! change their own password (`logins.rs`).

use super::Store;

#[derive(Debug, thiserror::Error)]
pub enum AdministratorError {
    #[error("{0}")]
    Database(#[from] sqlx::Error),
    #[error("the name is empty")]
    NoName,
    #[error("there is an administrator with this name already")]
    Exists,
    #[error("there is no administrator with this name")]
    Unknown,
}

impl Store {
    pub async fn administrators(&self) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar("SELECT name FROM administrators ORDER BY name")
            .fetch_all(&self.pool)
            .await
    }

    pub async fn add_administrator(
        &self,
        name: &str,
        password_hash: &str,
    ) -> Result<(), AdministratorError> {
        if name.is_empty() {
            return Err(AdministratorError::NoName);
        }
        let added = sqlx::query(
            "INSERT INTO administrators (name, password_hash) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(name)
        .bind(password_hash)
        .execute(&self.pool)
        .await?;
        found(added.rows_affected(), AdministratorError::Exists)
    }

    /// Also ends what was open under the old password.
    pub async fn set_password(
        &self,
        name: &str,
        password_hash: &str,
    ) -> Result<(), AdministratorError> {
        let mut transaction = self.pool.begin().await?;
        let changed = sqlx::query("UPDATE administrators SET password_hash = $2 WHERE name = $1")
            .bind(name)
            .bind(password_hash)
            .execute(&mut *transaction)
            .await?;
        found(changed.rows_affected(), AdministratorError::Unknown)?;
        sqlx::query(
            "DELETE FROM logins USING administrators a WHERE a.id = administrator AND a.name = $1",
        )
        .bind(name)
        .execute(&mut *transaction)
        .await?;
        Ok(transaction.commit().await?)
    }

    pub async fn remove_administrator(&self, name: &str) -> Result<(), AdministratorError> {
        let removed = sqlx::query("DELETE FROM administrators WHERE name = $1")
            .bind(name)
            .execute(&self.pool)
            .await?;
        found(removed.rows_affected(), AdministratorError::Unknown)
    }
}

fn found(rows: u64, otherwise: AdministratorError) -> Result<(), AdministratorError> {
    if rows == 0 { Err(otherwise) } else { Ok(()) }
}
