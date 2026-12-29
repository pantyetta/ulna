//! Clients in a real PostgreSQL. Run with `mise run test-database`.

use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use tempfile::TempDir;

use crate::{
    database::{port, setting, sql, table},
    radclient::status,
    server::Server,
};

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const READ: &str = "read the clients in the database";

fn encrypt(dir: &Path, name: &str, secret: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ulna"))
        .args(["encrypt-secret", "--name", name, "--key-file"])
        .arg(dir.join("clients-key"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{secret}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

/// A database of its own, and a server that knows no client but those in it.
fn start(name: &str) -> (TempDir, PathBuf, Server, SocketAddr) {
    sql("postgres", &format!("CREATE DATABASE {name}"));
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "postgres://postgres:admin@127.0.0.1:{}/{name}?sslmode=verify-full&sslrootcert={}\n",
        port(),
        setting("ULNA_TEST_DATABASE_CA")
    );
    fs::write(dir.path().join("url"), url).unwrap();
    let migrated = Command::new(env!("CARGO_BIN_EXE_ulna"))
        .args(["database", "migrate", "--url-file"])
        .arg(dir.path().join("url"))
        .status();
    assert!(migrated.unwrap().success());
    sql(
        name,
        "GRANT SELECT ON ulna_users, ulna_devices, ulna_clients, ulna_clients_version TO ulna",
    );
    fs::write(dir.path().join("clients-key"), format!("{KEY}\n")).unwrap();
    let path = dir.path().join("ulna.toml");
    let text = format!(
        "[server]\nlisten = [\"127.0.0.1:0\"]\n{}clients_key_file = \"clients-key\"\n",
        table(name, port())
    );
    fs::write(&path, text).unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();
    server.wait_for(READ);
    (dir, path, server, address)
}

fn is_answered(address: SocketAddr) -> bool {
    status(address).contains("Received Access-Accept")
}

#[test]
#[ignore = "needs a database"]
fn changes_of_clients_need_no_reload() {
    let (dir, path, mut server, address) = start("clients");
    assert!(!is_answered(address));

    let secret = encrypt(dir.path(), "nas", "0123456789abcdef");
    sql(
        "clients",
        &format!(
            "INSERT INTO ulna_clients (name, address, secret) VALUES ('nas', '127.0.0.1', '{secret}')"
        ),
    );
    server.wait_for(READ);
    assert!(is_answered(address));

    // The clients in memory outlive the database and a reload.
    sql("clients", "ALTER TABLE ulna_clients_version RENAME TO away");
    server.wait_for("keeping those known");
    assert!(is_answered(address));
    server.signal("-HUP");
    server.wait_for("configuration reloaded");
    assert!(is_answered(address));
    sql("clients", "ALTER TABLE away RENAME TO ulna_clients_version");
    server.wait_for(READ);

    let other = encrypt(dir.path(), "nas", "another secret of the client");
    sql(
        "clients",
        &format!("UPDATE ulna_clients SET secret = '{other}'"),
    );
    server.wait_for(READ);
    assert!(!is_answered(address));
    sql(
        "clients",
        &format!("UPDATE ulna_clients SET secret = '{secret}'"),
    );
    server.wait_for(READ);
    assert!(is_answered(address));
    sql("clients", "DELETE FROM ulna_clients");
    server.wait_for(READ);
    assert!(!is_answered(address));

    // The configuration no longer names the key.
    sql(
        "clients",
        &format!(
            "INSERT INTO ulna_clients (name, address, secret) VALUES ('nas', '127.0.0.1', '{secret}')"
        ),
    );
    server.wait_for(READ);
    assert!(is_answered(address));
    let text = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        text.replace("clients_key_file = \"clients-key\"\n", ""),
    )
    .unwrap();
    server.signal("-HUP");
    server.wait_for("configuration reloaded");
    assert!(!is_answered(address));
    assert!(!server.seen.contains("0123456789abcdef") && !server.seen.contains(KEY));
}

#[test]
#[ignore = "needs a database"]
fn a_bad_client_is_not_answered_as_part_of_a_wider_network() {
    let (dir, _, mut server, address) = start("bad_clients");
    let wide = encrypt(dir.path(), "wide", "0123456789abcdef");
    // The secret of another row does not work.
    sql(
        "bad_clients",
        &format!(
            "INSERT INTO ulna_clients (name, address, secret) VALUES
                 ('wide', '127.0.0.0/8', '{wide}'), ('nas', '127.0.0.1', '{wide}')"
        ),
    );
    server.wait_for("invalid client in the database");
    server.wait_for(READ);
    assert!(!is_answered(address));
    sql("bad_clients", "DELETE FROM ulna_clients WHERE name = 'nas'");
    server.wait_for(READ);
    assert!(is_answered(address));
}

#[test]
#[ignore = "needs a database"]
fn every_change_makes_a_new_version_that_never_returns() {
    let (_dir, _, _server, _) = start("client_versions");
    // Fails unless each statement changes the version, even from a higher
    // number than the clock gives, and even in another schema.
    sql(
        "client_versions",
        "DO $$ DECLARE before bigint; now bigint; statement text; BEGIN
             SET LOCAL search_path = pg_catalog;
             FOREACH statement IN ARRAY ARRAY[
                 $s$INSERT INTO public.ulna_clients (name, address, secret)
                    VALUES ('a', '192.0.2.1', 'v1:')$s$,
                 'UPDATE public.ulna_clients SET mac_authentication = true',
                 'DELETE FROM public.ulna_clients',
                 'TRUNCATE public.ulna_clients',
                 'UPDATE public.ulna_clients_version SET version = 9000000000000000000',
                 'TRUNCATE public.ulna_clients'
             ] LOOP
                 SELECT version INTO before FROM public.ulna_clients_version;
                 EXECUTE statement;
                 SELECT version INTO now FROM public.ulna_clients_version;
                 ASSERT now > before AND now > 1700000000000000, statement;
             END LOOP;
         END $$",
    );
}
