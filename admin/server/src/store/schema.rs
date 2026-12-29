//! The versions of the tables. Only an administrator changes them, never the
//! running server. Never change the SQL of a released version: add another.

use sqlx::{
    AssertSqlSafe, SqlStr,
    migrate::{MigrateError, Migration, MigrationType, Migrator},
};

use super::Store;

const HISTORY: &str = "ulna_admin_migrations";

struct Version {
    name: &'static str,
    up: &'static str,
    down: &'static str,
}

macro_rules! version {
    ($name:literal) => {
        Version {
            name: $name,
            up: include_str!(concat!("../../migrations/", $name, ".up.sql")),
            down: include_str!(concat!("../../migrations/", $name, ".down.sql")),
        }
    };
}

/// In order; the first is version 1.
const VERSIONS: &[Version] = &[version!("0001_administrators")];

pub const LATEST: i64 = VERSIONS.len() as i64;

fn migrator() -> Migrator {
    let migration = |number, version: &Version, kind, sql| {
        let sql = SqlStr::from_static(sql);
        Migration::new(number, version.name.into(), kind, sql, false)
    };
    let migrations = (1..).zip(VERSIONS).flat_map(|(number, version)| {
        [
            migration(number, version, MigrationType::ReversibleUp, version.up),
            migration(number, version, MigrationType::ReversibleDown, version.down),
        ]
    });
    let mut migrator = Migrator::with_migrations(migrations.collect());
    migrator.dangerous_set_table_name(HISTORY);
    migrator
}

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error("{0}")]
    Database(#[from] sqlx::Error),
    #[error("{0}")]
    Failed(#[from] MigrateError),
    #[error("there is no version {0}; the latest is {LATEST}")]
    NoSuchVersion(i64),
    #[error(
        "the database has version {0}, but this ulna-admin knows only up to {LATEST}: \
         use the newer one that made it"
    )]
    TooNew(i64),
    #[error(
        "going back from version {0} to {1} can destroy data: make a backup, then add \
         --allow-data-loss"
    )]
    DataLoss(i64, i64),
}

fn plan(current: i64, target: Option<i64>, allow_loss: bool) -> Result<i64, MigrationError> {
    let target = target.unwrap_or(LATEST);
    if current > LATEST {
        Err(MigrationError::TooNew(current))
    } else if !(0..=LATEST).contains(&target) {
        Err(MigrationError::NoSuchVersion(target))
    } else if target < current && !allow_loss {
        Err(MigrationError::DataLoss(current, target))
    } else {
        Ok(target)
    }
}

impl Store {
    /// 0 is a database without our tables. Changes nothing.
    pub async fn version(&self) -> Result<i64, sqlx::Error> {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(HISTORY)
            .fetch_one(&self.pool)
            .await?;
        if !exists {
            return Ok(0);
        }
        let query = format!("SELECT coalesce(max(version), 0) FROM {HISTORY}");
        sqlx::query_scalar(AssertSqlSafe(query))
            .fetch_one(&self.pool)
            .await
    }

    /// Returns the versions before and after.
    pub async fn migrate(
        &self,
        target: Option<i64>,
        allow_loss: bool,
    ) -> Result<(i64, i64), MigrationError> {
        let current = self.version().await?;
        let target = plan(current, target, allow_loss)?;
        if target < current {
            migrator().undo(&self.pool, target).await?;
        } else {
            // Even if there is nothing to do: this compares the checksums.
            migrator().run_to(target, &self.pool).await?;
        }
        Ok((current, target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans() {
        assert_eq!(plan(0, None, false).unwrap(), LATEST);
        assert_eq!(plan(LATEST, None, false).unwrap(), LATEST);
        assert_eq!(plan(1, Some(0), true).unwrap(), 0);
        use MigrationError as E;
        assert!(matches!(plan(1, Some(0), false), Err(E::DataLoss(1, 0))));
        assert!(matches!(plan(0, Some(99), true), Err(E::NoSuchVersion(99))));
        assert!(matches!(plan(0, Some(-1), true), Err(E::NoSuchVersion(-1))));
        assert!(matches!(plan(99, Some(1), true), Err(E::TooNew(99))));
    }

    #[test]
    fn files_are_numbered_like_their_versions_and_none_is_forgotten() {
        for (number, version) in (1..).zip(VERSIONS) {
            assert!(version.name.starts_with(&format!("{number:04}_")));
        }
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
        let files = std::fs::read_dir(directory).unwrap().count();
        assert_eq!(files, 2 * VERSIONS.len());
    }
}
