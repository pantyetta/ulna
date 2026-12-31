//! Who has logged in, and who tries too often.

use aws_lc_rs::digest::{SHA256, digest};
use tracing::Instrument;

use super::{Store, span};

const MOST_ATTEMPTS: i64 = 5;

/// What the database has of a token. It is random and long, so nobody can find
/// it from the hash, however fast that is to compute.
fn hash(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

pub struct Administrator {
    pub id: i32,
    pub password_hash: String,
}

impl Store {
    /// Counts an attempt before the slow check of the password, so that many
    /// at once do not get around the limit. `false`: refuse it.
    pub async fn may_try(&self, name: &str, address: &str) -> Result<bool, sqlx::Error> {
        let work = async {
            sqlx::query("DELETE FROM login_attempts WHERE at < now() - interval '15 minutes'")
                .execute(&self.pool)
                .await?;
            sqlx::query("INSERT INTO login_attempts (name, address) VALUES ($1, $2)")
                .bind(name)
                .bind(address)
                .execute(&self.pool)
                .await?;
            // By address, too: otherwise anyone could lock an administrator out.
            let attempts: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM login_attempts WHERE name = $1 AND address = $2",
            )
            .bind(name)
            .bind(address)
            .fetch_one(&self.pool)
            .await?;
            Ok(attempts <= MOST_ATTEMPTS)
        };
        work.instrument(span("INSERT", "login_attempts")).await
    }

    pub async fn administrator(&self, name: &str) -> Result<Option<Administrator>, sqlx::Error> {
        let row = sqlx::query_as("SELECT id, password_hash FROM administrators WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .instrument(span("SELECT", "administrators"))
            .await?;
        Ok(row.map(|(id, password_hash)| Administrator { id, password_hash }))
    }

    /// `false` if the password has changed since it was checked.
    pub async fn log_in(
        &self,
        administrator: &Administrator,
        name: &str,
        address: &str,
        token: &str,
    ) -> Result<bool, sqlx::Error> {
        let work = async {
            let mut transaction = self.pool.begin().await?;
            // Locked, so that a change of the password waits and then ends this one.
            let locked: Option<i32> = sqlx::query_scalar(
                "SELECT id FROM administrators WHERE id = $1 AND password_hash = $2 FOR SHARE",
            )
            .bind(administrator.id)
            .bind(&administrator.password_hash)
            .fetch_optional(&mut *transaction)
            .await?;
            if locked.is_none() {
                return Ok(false);
            }
            sqlx::query("INSERT INTO logins (token_sha256, administrator) VALUES ($1, $2)")
                .bind(hash(token))
                .bind(administrator.id)
                .execute(&mut *transaction)
                .await?;
            sqlx::query("DELETE FROM login_attempts WHERE name = $1 AND address = $2")
                .bind(name)
                .bind(address)
                .execute(&mut *transaction)
                .await?;
            sqlx::query(
                "DELETE FROM logins WHERE used_at < now() - interval '1 hour'
                 OR started_at < now() - interval '12 hours'",
            )
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await?;
            Ok(true)
        };
        work.instrument(span("INSERT", "logins")).await
    }

    /// Ends every login of the administrator and begins a new one. `false` if
    /// the password has changed since it was checked.
    pub async fn change_password(
        &self,
        administrator: &Administrator,
        password_hash: &str,
        name: &str,
        address: &str,
        token: &str,
    ) -> Result<bool, sqlx::Error> {
        let work = async {
            let mut transaction = self.pool.begin().await?;
            let changed = sqlx::query(
                "UPDATE administrators SET password_hash = $3
                 WHERE id = $1 AND password_hash = $2",
            )
            .bind(administrator.id)
            .bind(&administrator.password_hash)
            .bind(password_hash)
            .execute(&mut *transaction)
            .await?;
            if changed.rows_affected() == 0 {
                return Ok(false);
            }
            sqlx::query("DELETE FROM logins WHERE administrator = $1")
                .bind(administrator.id)
                .execute(&mut *transaction)
                .await?;
            sqlx::query("INSERT INTO logins (token_sha256, administrator) VALUES ($1, $2)")
                .bind(hash(token))
                .bind(administrator.id)
                .execute(&mut *transaction)
                .await?;
            sqlx::query("DELETE FROM login_attempts WHERE name = $1 AND address = $2")
                .bind(name)
                .bind(address)
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
            Ok(true)
        };
        work.instrument(span("UPDATE", "administrators")).await
    }

    /// The name of the administrator, if the login still counts.
    pub async fn who_is(&self, token: &str) -> Result<Option<String>, sqlx::Error> {
        let row: Option<(String, bool)> = sqlx::query_as(
            "SELECT a.name, l.used_at < now() - interval '1 minute'
             FROM logins l JOIN administrators a ON a.id = l.administrator
             WHERE l.token_sha256 = $1 AND l.used_at > now() - interval '1 hour'
             AND l.started_at > now() - interval '12 hours'",
        )
        .bind(hash(token))
        .fetch_optional(&self.pool)
        .instrument(span("SELECT", "logins"))
        .await?;
        let Some((name, stale)) = row else {
            return Ok(None);
        };
        if stale {
            sqlx::query("UPDATE logins SET used_at = now() WHERE token_sha256 = $1")
                .bind(hash(token))
                .execute(&self.pool)
                .instrument(span("UPDATE", "logins"))
                .await?;
        }
        Ok(Some(name))
    }

    pub async fn log_out(&self, token: &str) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM logins WHERE token_sha256 = $1")
            .bind(hash(token))
            .execute(&self.pool)
            .instrument(span("DELETE", "logins"))
            .await
            .map(drop)
    }
}
