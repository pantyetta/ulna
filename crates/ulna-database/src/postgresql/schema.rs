//! The versions of the tables in PostgreSQL. Never change the SQL of a
//! released version: add another one.

use sqlx::{
    AssertSqlSafe, SqlStr,
    migrate::{MigrateError, Migration, MigrationType, Migrator},
};

use super::PostgreSql;

/// Not the default name, which other programs in the same database may use.
const HISTORY: &str = "ulna_migrations";

struct Version {
    name: &'static str,
    up: &'static str,
    down: &'static str,
}

macro_rules! version {
    ($name:literal) => {
        Version {
            name: $name,
            up: include_str!(concat!("../../migrations/postgresql/", $name, ".up.sql")),
            down: include_str!(concat!("../../migrations/postgresql/", $name, ".down.sql")),
        }
    };
}

/// In order; the first is version 1.
const VERSIONS: &[Version] = &[
    version!("0001_users"),
    version!("0002_devices"),
    version!("0003_vlan"),
    version!("0004_clients"),
    version!("0005_sessions"),
    version!("0006_radsec_clients"),
    version!("0007_encrypted_passwords"),
];

fn migrator() -> Migrator {
    let migration = |number, version: &Version, kind, sql| {
        Migration::new(
            number,
            version.name.into(),
            kind,
            SqlStr::from_static(sql),
            false,
        )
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

impl PostgreSql {
    pub fn latest_schema_version(&self) -> i64 {
        VERSIONS.len() as i64
    }

    /// Changes nothing, not even an empty database.
    pub async fn schema_version(&self) -> Result<i64, sqlx::Error> {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(HISTORY)
            .fetch_one(self.pool())
            .await?;
        if !exists {
            return Ok(0);
        }
        let query = format!("SELECT coalesce(max(version), 0) FROM {HISTORY}");
        sqlx::query_scalar(AssertSqlSafe(query))
            .fetch_one(self.pool())
            .await
    }

    pub async fn upgrade(&self, target: i64) -> Result<(), MigrateError> {
        migrator().run_to(target, self.pool()).await
    }

    pub async fn downgrade(&self, target: i64) -> Result<(), MigrateError> {
        migrator().undo(self.pool(), target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_numbered_like_their_versions_and_none_is_forgotten() {
        for (number, version) in (1..).zip(VERSIONS) {
            assert!(
                version.name.starts_with(&format!("{number:04}_")),
                "{}",
                version.name
            );
        }
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/postgresql");
        let files = std::fs::read_dir(directory).unwrap().count();
        assert_eq!(files, 2 * VERSIONS.len());
    }
}
