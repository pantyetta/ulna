//! `ulna database` against a real PostgreSQL. Run with
//! `mise run test-database`.

use std::{
    fs,
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

use crate::database::{port, setting, sql};

/// A database of its own for each test.
struct Tables {
    name: &'static str,
    dir: TempDir,
}

impl Tables {
    fn create(name: &'static str) -> Self {
        sql("postgres", &format!("CREATE DATABASE {name}"));
        let dir = tempfile::tempdir().unwrap();
        let url = format!(
            "postgres://postgres:admin@127.0.0.1:{}/{name}?sslmode=verify-full&sslrootcert={}\n",
            port(),
            setting("ULNA_TEST_DATABASE_CA")
        );
        fs::write(dir.path().join("url"), url).unwrap();
        Self { name, dir }
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ulna"));
        command
            .arg("database")
            .args(arguments.split_whitespace())
            .arg("--url-file")
            .arg(self.dir.path().join("url"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn succeeds(&self, arguments: &str) -> String {
        let (ok, output) = text(&self.command(arguments).output().unwrap());
        assert!(ok, "{arguments}: {output}");
        output
    }

    fn fails(&self, arguments: &str) -> String {
        let (ok, output) = text(&self.command(arguments).output().unwrap());
        assert!(!ok, "{arguments}: {output}");
        assert!(!output.contains("admin"), "{output}");
        output
    }

    fn sql(&self, statements: &str) {
        sql(self.name, statements);
    }

    fn version(&self) -> String {
        let status = self.succeeds("status");
        let line = status.lines().next().unwrap();
        line.strip_prefix("current version: ").unwrap().to_owned()
    }
}

fn text(output: &Output) -> (bool, String) {
    let text = [&output.stdout[..], &output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}

#[test]
#[ignore = "needs a database"]
fn goes_up_and_down_step_by_step() {
    let tables = Tables::create("steps");
    assert_eq!(tables.version(), "0");
    assert!(
        tables
            .succeeds("migrate --to 1")
            .contains("from version 0 to 1")
    );
    tables.sql("INSERT INTO ulna_users (name, password) VALUES ('old', 'x')");
    assert!(tables.succeeds("migrate").contains("from version 1 to 7"));
    tables.sql("INSERT INTO ulna_devices VALUES ('02:00:5e:00:53:01')");
    assert!(tables.succeeds("migrate").contains("already at version 7"));

    let refusal = tables.fails("migrate --to 1");
    assert!(refusal.contains("--allow-data-loss"), "{refusal}");
    assert_eq!(tables.version(), "7");
    tables.succeeds("migrate --to 2 --allow-data-loss");
    tables.sql("INSERT INTO ulna_devices VALUES ('02:00:5e:00:53:02')");
    tables.succeeds("migrate --to 1 --allow-data-loss");
    assert_eq!(tables.version(), "1");
    // Fails unless the devices are gone.
    tables.sql(
        "DO $$ BEGIN
             ASSERT to_regclass('ulna_devices') IS NULL;
         END $$",
    );
    tables.succeeds("migrate --to 0 --allow-data-loss");
    assert_eq!(tables.version(), "0");
    tables.succeeds("migrate");
    assert_eq!(tables.version(), "7");
}

#[test]
#[ignore = "needs a database"]
fn passwords_of_another_form_are_not_kept() {
    let tables = Tables::create("passwords");
    tables.succeeds("migrate --to 6");
    let count = || sql(tables.name, "SELECT count(*) FROM ulna_users");
    let old = "INSERT INTO ulna_users (name, password) VALUES ('a', 'x')";
    let new = "INSERT INTO ulna_users (name, encrypted_password) VALUES ('a', 'v1:x')";
    tables.sql(old);
    tables.succeeds("migrate");
    assert_eq!(count(), "0");
    tables.sql(new);
    tables.succeeds("migrate --to 6 --allow-data-loss");
    assert_eq!(count(), "0");
    tables.sql(old);
}

#[test]
#[ignore = "needs a database"]
fn a_failed_version_leaves_the_one_before() {
    let tables = Tables::create("conflict");
    tables.sql("CREATE TABLE ulna_devices (mine int)");
    let error = tables.fails("migrate");
    assert!(error.contains("ulna_devices"), "{error}");
    assert_eq!(tables.version(), "1");
    tables.sql("DROP TABLE ulna_devices");
    tables.succeeds("migrate");
    assert_eq!(tables.version(), "7");
}

#[test]
#[ignore = "needs a database"]
fn several_at_once_take_turns() {
    let tables = Tables::create("crowd");
    let running: Vec<_> = (0..4)
        .map(|_| tables.command("migrate").spawn().unwrap())
        .collect();
    for child in running {
        let (ok, output) = text(&child.wait_with_output().unwrap());
        assert!(ok, "{output}");
    }
    assert_eq!(tables.version(), "7");
}

#[test]
#[ignore = "needs a database"]
fn changed_and_unknown_versions_are_noticed() {
    let tables = Tables::create("history");
    tables.succeeds("migrate");
    // As if the SQL had been edited after its release.
    tables.sql("UPDATE ulna_migrations SET checksum = 'x' WHERE version = 1");
    let error = tables.fails("migrate");
    assert!(error.contains("has been modified"), "{error}");
    // As if a newer ulna had been here.
    tables.sql("INSERT INTO ulna_migrations VALUES (99, 'future', now(), true, 'x', 0)");
    for arguments in ["migrate", "migrate --to 1 --allow-data-loss"] {
        let error = tables.fails(arguments);
        assert!(error.contains("use the newer ulna"), "{error}");
    }
}

#[test]
#[ignore = "needs a database"]
fn the_role_of_the_server_cannot_change_tables() {
    let tables = Tables::create("restricted");
    let path = tables.dir.path().join("url");
    let url = fs::read_to_string(&path).unwrap();
    fs::write(&path, url.replace("postgres:admin@", "ulna:read-only@")).unwrap();
    assert!(tables.fails("migrate").contains("permission denied"));
}

#[test]
#[ignore = "needs a database"]
fn old_connections_are_deleted_on_demand() {
    let tables = Tables::create("history_of_connections");
    tables.succeeds("migrate");
    tables.sql(
        "INSERT INTO ulna_sessions (client, nas, session_id, started_at, updated_at, stopped_at)
         SELECT 'a', 'b', kind || n, now() - age, now() - age, CASE kind WHEN 'open' THEN NULL ELSE now() - age END
         FROM (VALUES ('open', interval '91 days'), ('ended', interval '91 days'),
                      ('new', interval '89 days')) AS kinds (kind, age), generate_series(1, 6000) n",
    );
    let output = tables.succeeds("prune-sessions --days 90");
    assert!(output.contains("deleted 12000 connections"), "{output}");
    let left = sql(
        tables.name,
        "SELECT count(*), min(session_id) FROM ulna_sessions",
    );
    assert_eq!(left, "6000|new1");
}
