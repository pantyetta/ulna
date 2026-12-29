//! Versions of the tables (design 0011). Only an administrator changes them,
//! never the running server.

use sqlx::migrate::MigrateError;
use ulna_auth::StoreError;

use crate::Database;

/// 0 is a database without tables of ulna.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    pub current: i64,
    /// The newest that this program knows.
    pub latest: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Unavailable(#[from] StoreError),
    #[error("there is no version {0}; the latest is {1}")]
    NoSuchVersion(i64, i64),
    #[error(
        "the database has version {current}, but this ulna knows only up to {latest}: \
         use the newer ulna that made it"
    )]
    TooNew { current: i64, latest: i64 },
    #[error(
        "going back from version {current} to {target} can destroy data: make a backup, \
         then add --allow-data-loss"
    )]
    DataLoss { current: i64, target: i64 },
    #[error("{0}")]
    Failed(#[from] MigrateError),
}

impl Database {
    pub async fn versions(&self) -> Result<Versions, MigrationError> {
        let current = self.in_time(self.postgresql.schema_version()).await?;
        let latest = self.postgresql.latest_schema_version();
        Ok(Versions { current, latest })
    }

    /// Goes to the target, or to the latest version. Returns the versions
    /// before and after. May take as long as the tables are large.
    pub async fn migrate(
        &self,
        target: Option<i64>,
        allow_data_loss: bool,
    ) -> Result<(i64, i64), MigrationError> {
        let versions = self.versions().await?;
        let target = plan(versions, target, allow_data_loss)?;
        if target < versions.current {
            self.postgresql.downgrade(target).await?;
        } else {
            // Even if there is nothing to do: this compares the checksums.
            self.postgresql.upgrade(target).await?;
        }
        Ok((versions.current, target))
    }
}

fn plan(
    Versions { current, latest }: Versions,
    target: Option<i64>,
    allow_data_loss: bool,
) -> Result<i64, MigrationError> {
    if current > latest {
        return Err(MigrationError::TooNew { current, latest });
    }
    let target = target.unwrap_or(latest);
    if !(0..=latest).contains(&target) {
        return Err(MigrationError::NoSuchVersion(target, latest));
    }
    if target < current && !allow_data_loss {
        return Err(MigrationError::DataLoss { current, target });
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans() {
        let plan = |current, target, allow| {
            let versions = Versions { current, latest: 3 };
            plan(versions, target, allow)
        };
        assert!(matches!(plan(0, None, false), Ok(3)));
        assert!(matches!(plan(3, None, false), Ok(3)));
        assert!(matches!(plan(1, Some(2), false), Ok(2)));
        assert!(matches!(plan(2, Some(1), true), Ok(1)));
        assert!(matches!(plan(2, Some(0), true), Ok(0)));
        assert!(matches!(
            plan(2, Some(1), false),
            Err(MigrationError::DataLoss { .. })
        ));
        assert!(matches!(
            plan(0, Some(4), true),
            Err(MigrationError::NoSuchVersion(4, 3))
        ));
        assert!(matches!(
            plan(0, Some(-1), true),
            Err(MigrationError::NoSuchVersion(..))
        ));
        for allow in [false, true] {
            assert!(matches!(
                plan(4, Some(1), allow),
                Err(MigrationError::TooNew { .. })
            ));
        }
    }
}
