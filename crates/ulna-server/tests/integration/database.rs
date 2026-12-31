//! Users and devices in a real PostgreSQL. Run with `mise run test-database`.

use std::{
    env, fs,
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::Command,
    sync::Once,
    thread,
};

use ulna_database::Keys;

use crate::{
    eapol::{eapol_test, setup},
    radclient::radclient,
    server::Server,
};

pub fn setting(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set: use `mise run test-database`"))
}

/// As the administrator, whose rights ulna does not have. Returns the rows,
/// with `|` between the columns.
pub fn sql(database: &str, statements: &str) -> String {
    let out = Command::new("podman")
        .args([
            "exec",
            &setting("ULNA_TEST_DATABASE_CONTAINER"),
            "psql",
            "-qXAt",
        ])
        .args(["-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", database])
        .args(["-c", statements])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

pub fn port() -> u16 {
    setting("ULNA_TEST_DATABASE_PORT").parse().unwrap()
}

pub fn table(database: &str, port: u16) -> String {
    let ca = setting("ULNA_TEST_DATABASE_CA");
    format!(
        "[database]\nurl = \"postgres://ulna:read-only@127.0.0.1:{port}/{database}\
         ?sslmode=verify-full&sslrootcert={ca}\"\n"
    )
}

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

/// As above, for a database whose users are to be authenticated.
pub fn users(port: u16) -> String {
    static KEY_FILE: Once = Once::new();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("clients-key");
    KEY_FILE.call_once(|| fs::write(&path, KEY).unwrap());
    let table = table("radius", port);
    format!("{table}clients_key_file = \"{}\"\n", path.display())
}

pub fn encrypt(user: &str, password: &str) -> String {
    let keys = Keys::parse(KEY.as_bytes()).unwrap();
    keys.encrypt_password(user, password).unwrap()
}

pub fn add_user(name: &str, password: &str) {
    let password = encrypt(name, password);
    sql(
        "radius",
        &format!(
            "INSERT INTO ulna_users (name, encrypted_password) VALUES ('{name}', '{password}')"
        ),
    );
}

fn start(dir: &Path, database: &str) -> (Server, SocketAddr) {
    let path = dir.join("ulna.toml");
    fs::write(
        &path,
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n{database}\
             [[clients]]\nname = \"switch\"\naddress = \"127.0.0.1\"\n\
             secret = \"0123456789abcdef\"\nmac_authentication = true\n\
             [[users]]\nname = \"emergency\"\npassword = \"s3cret\"\n"
        ),
    )
    .unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();
    (server, address)
}

fn pap(address: SocketAddr, user: &str, password: &str) -> String {
    let login = format!("User-Name = \"{user}\"\nUser-Password = \"{password}\"");
    radclient(address, &login)
}

#[test]
#[ignore = "needs a database"]
fn changes_apply_to_the_next_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let (mut server, address) = start(dir.path(), &users(port()));
    server.wait_for("database ready");
    let mut expect = |user: &str, password: &str, result: &str, reason: &str| {
        let output = pap(address, user, password);
        assert!(
            output.contains(&format!("Received Access-{result}")),
            "{output}"
        );
        server.wait_for(&format!("reason=\"{reason}\""));
    };
    expect("changing", "one", "Reject", "unknown_user");
    add_user("changing", "one");
    expect("changing", "one", "Accept", "ok");
    expect("Changing", "one", "Reject", "unknown_user");
    let password = encrypt("changing", "two");
    sql(
        "radius",
        &format!("UPDATE ulna_users SET encrypted_password = '{password}' WHERE name = 'changing'"),
    );
    expect("changing", "one", "Reject", "wrong_password");
    expect("changing", "two", "Accept", "ok");
    sql("radius", "DELETE FROM ulna_users WHERE name = 'changing'");
    expect("changing", "two", "Reject", "unknown_user");
    // One bad row must not look like a broken server.
    let password = encrypt("another", "one");
    sql(
        "radius",
        &format!(
            "INSERT INTO ulna_users (name, encrypted_password) VALUES ('stolen', '{password}')"
        ),
    );
    expect("stolen", "one", "Reject", "invalid_entry");
    // Not a name that the database could hold, nor an attack on the query.
    expect("a\\000b", "x", "Reject", "unknown_user");
    expect("' OR 'a' = 'a", "x", "Reject", "unknown_user");
}

#[test]
#[ignore = "needs a database"]
fn devices_come_from_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let (mut server, address) = start(dir.path(), &table("radius", port()));
    let mac = "02005E005310";
    let login =
        format!("User-Name = {mac}\nUser-Password = {mac}\nCalling-Station-Id = 02-00-5E-00-53-10");
    assert!(radclient(address, &login).contains("Received Access-Reject"));
    server.wait_for("reason=\"unknown_device\"");
    sql(
        "radius",
        "INSERT INTO ulna_devices VALUES ('02:00:5e:00:53:10', 30)",
    );
    let output = radclient(address, &login);
    assert!(output.contains("Received Access-Accept"), "{output}");
    assert!(
        output.contains("Tunnel-Private-Group-Id:0 = \"30\""),
        "{output}"
    );
}

#[test]
#[ignore = "needs a database"]
fn eap_uses_the_same_users() {
    add_user("stored", "wonderland");
    let (dir, _server, address) = setup(&users(port()));
    let ca = dir.path().join("ca.pem");
    for method in [
        "eap=PEAP\nphase2=\"auth=MSCHAPV2\"",
        "eap=TTLS\nphase2=\"auth=PAP\"",
    ] {
        for (password, expected) in [("wonderland", true), ("wrong", false)] {
            let network = format!(
                "{method}\nca_cert=\"{}\"\nidentity=\"stored\"\npassword=\"{password}\"",
                ca.display()
            );
            let (ok, output) = eapol_test(dir.path(), address, &network, true);
            assert_eq!(ok, expected, "{output}");
        }
    }
}

/// Passes connections on to the database.
pub fn forward(listener: TcpListener) {
    thread::spawn(move || {
        for client in listener.incoming().map_while(Result::ok) {
            let database = TcpStream::connect(("127.0.0.1", port())).unwrap();
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), database.try_clone().unwrap()),
                (database, client),
            ] {
                thread::spawn(move || std::io::copy(&mut from, &mut to));
            }
        }
    });
}

#[test]
#[ignore = "needs a database"]
fn no_reply_while_the_database_is_away() {
    add_user("patient", "s3cret");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let away = listener.local_addr().unwrap();
    drop(listener);
    let dir = tempfile::tempdir().unwrap();
    let database = format!("{}timeout_ms = 500\n", users(away.port()));
    let (mut server, address) = start(dir.path(), &database);
    server.wait_for("database not ready");
    // Known without the database.
    let output = pap(address, "emergency", "s3cret");
    assert!(output.contains("Received Access-Accept"), "{output}");
    let output = pap(address, "patient", "s3cret");
    assert!(!output.contains("Received Access-"), "{output}");
    server.wait_for("cannot check the user, not answering");

    forward(TcpListener::bind(away).unwrap());
    let output = pap(address, "patient", "s3cret");
    assert!(output.contains("Received Access-Accept"), "{output}");
}

#[test]
#[ignore = "needs a database"]
fn an_unknown_certificate_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let database = format!(
        "[database]\nurl = \"postgres://ulna:read-only@127.0.0.1:{}/radius?sslmode=verify-full\"\n",
        port()
    );
    let (mut server, _) = start(dir.path(), &database);
    server.wait_for("database not ready");
    assert!(!server.seen.contains("read-only"));
}
