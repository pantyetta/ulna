//! Reports about connections, with `radclient` and `eapol_test`, stored in a
//! real PostgreSQL. Run with `mise run test-database`.

use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::Path,
};

use tempfile::TempDir;

use crate::{
    database::{forward, port, sql, table},
    eapol::{eapol_test, setup},
    radclient::{acct, radclient, status},
    server::Server,
};

const ACCOUNTING: &str =
    "[accounting]\nlisten = [\"127.0.0.2:0\"]\nkeep_days = 30\ninterim_interval = 600\n";

fn start_with(dir: &Path, database: &str) -> (Server, SocketAddr, SocketAddr) {
    let path = dir.join("ulna.toml");
    fs::write(
        &path,
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\nlog_filter = \"debug\"\n\
             {database}{ACCOUNTING}\
             [[clients]]\nname = \"switch\"\naddress = \"127.0.0.1\"\n\
             secret = \"0123456789abcdef\"\n\
             [[users]]\nname = \"emergency\"\npassword = \"s3cret\"\n"
        ),
    )
    .unwrap();
    let mut server = Server::start(&path);
    let authentication = server.wait_for_address();
    let accounting = server.wait_for_address();
    (server, authentication, accounting)
}

fn start() -> (TempDir, Server, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let (mut server, _, accounting) = start_with(dir.path(), &table("radius", port()));
    server.wait_for("accounting ready");
    (dir, server, accounting)
}

/// Each test has a NAS of its own.
fn report(address: SocketAddr, nas: &str, attributes: &str) {
    let attributes = attributes.replace(", ", "\n");
    let output = acct(address, &format!("NAS-Identifier = {nas}\n{attributes}\n"));
    assert!(output.contains("Received Accounting-Response"), "{output}");
}

fn rows(nas: &str, columns: &str) -> String {
    sql(
        "radius",
        &format!("SELECT {columns} FROM ulna_sessions WHERE nas = '{nas}' ORDER BY id"),
    )
}

#[test]
#[ignore = "needs a database"]
fn a_connection_becomes_one_row() {
    let (_dir, _server, address) = start();
    let who = "Acct-Session-Id = 8A01, User-Name = alice, Calling-Station-Id = 02-00-5E-00-53-01";
    report(
        address,
        "one",
        &format!("Acct-Status-Type = Start, {who}, NAS-Port = 7"),
    );
    assert_eq!(
        rows(
            "one",
            "client, user_name, calling_station, nas_port, stopped_at IS NULL"
        ),
        "switch|alice|02:00:5e:00:53:01|7|t"
    );
    let interim = "Acct-Status-Type = Interim-Update, Acct-Session-Time = 0, \
                   Acct-Input-Octets = 500, Framed-IP-Address = 198.51.100.3";
    report(address, "one", &format!("{interim}, {who}"));
    let stop = "Acct-Status-Type = Stop, Acct-Session-Time = 1, Acct-Input-Octets = 1, \
                Acct-Input-Gigawords = 2, Acct-Output-Octets = 7, Acct-Terminate-Cause = User-Request";
    report(address, "one", &format!("{stop}, {who}"));
    // The same again, as after a lost reply: another Identifier and delay.
    report(
        address,
        "one",
        &format!("{stop}, {who}, Acct-Delay-Time = 1"),
    );
    // Overtaken by the Stop.
    report(
        address,
        "one",
        &format!("{interim}, {who}, Acct-Delay-Time = 2"),
    );
    let columns = "framed_ip, duration_seconds, input_octets, output_octets, terminate_cause, \
                   stopped_at >= started_at, updated_at >= stopped_at";
    assert_eq!(
        rows("one", columns),
        "198.51.100.3|1|8589934593|7|user_request|t|t"
    );
}

#[test]
#[ignore = "needs a database"]
fn lost_reports_and_reused_numbers() {
    let (_dir, _server, address) = start();
    // No Start came, and the Stop only after an hour.
    let stop = "Acct-Status-Type = Stop, Acct-Session-Id = 1, Acct-Session-Time = 60, \
                Acct-Delay-Time = 3600";
    report(address, "reused", stop);
    report(
        address,
        "reused",
        "Acct-Status-Type = Start, Acct-Session-Id = 1",
    );
    let columns = "round(extract(epoch FROM now() - started_at) / 60), \
                   round(extract(epoch FROM stopped_at - started_at)), stopped_at IS NULL";
    assert_eq!(rows("reused", columns), "61|60|f\n0||t");
}

#[test]
#[ignore = "needs a database"]
fn a_restarted_nas_has_no_connections() {
    let (_dir, _server, address) = start();
    for nas in ["restarted", "other"] {
        report(
            address,
            nas,
            "Acct-Status-Type = Start, Acct-Session-Id = 1",
        );
    }
    report(address, "restarted", "Acct-Status-Type = Accounting-On");
    let columns = "stopped_at = updated_at, terminate_cause";
    assert_eq!(rows("restarted", columns), "t|lost");
    assert_eq!(rows("other", columns), "|");
    // It was only the accounting that restarted.
    let interim = "Acct-Status-Type = Interim-Update, Acct-Session-Id = 1, Acct-Session-Time = 1";
    report(address, "restarted", interim);
    assert_eq!(rows("restarted", columns), "|");
}

#[test]
#[ignore = "needs a database"]
fn servers_share_the_connections() {
    let ((_d1, _s1, one), (_d2, _s2, two)) = (start(), start());
    std::thread::scope(|scope| {
        for (i, address) in [one, two].into_iter().cycle().take(12).enumerate() {
            scope.spawn(move || {
                let kind = ["Start", "Interim-Update", "Stop"][i % 3];
                let attributes = format!(
                    "Acct-Status-Type = {kind}, Acct-Session-Id = 1, Acct-Session-Time = 0"
                );
                report(address, "shared", &attributes);
            });
        }
    });
    assert_eq!(rows("shared", "stopped_at IS NOT NULL"), "t");
}

#[test]
#[ignore = "needs a database"]
fn what_is_not_stored_gets_no_reply() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let away = listener.local_addr().unwrap();
    drop(listener);
    let dir = tempfile::tempdir().unwrap();
    let database = format!("{}timeout_ms = 500\n", table("radius", away.port()));
    let (mut server, authentication, address) = start_with(dir.path(), &database);
    server.wait_for("accounting not ready");
    let start = "NAS-Identifier = away\nAcct-Status-Type = Start\nAcct-Session-Id = 1\n";
    let output = acct(address, start);
    assert!(!output.contains("Received"), "{output}");
    server.wait_for("cannot store a report, not answering");
    assert!(!status(address).contains("Received"));
    let login = "User-Name = emergency\nUser-Password = s3cret";
    let output = radclient(authentication, login);
    assert!(output.contains("Received Access-Accept"), "{output}");
    assert!(output.contains("Acct-Interim-Interval = 600"), "{output}");

    forward(TcpListener::bind(away).unwrap());
    server.wait_for("accounting ready");
    let output = status(address);
    assert!(output.contains("Received Accounting-Response"), "{output}");
    assert!(acct(address, start).contains("Received Accounting-Response"));
    assert_eq!(rows("away", "count(*) OVER ()"), "1");

    // Nothing that could be stored.
    for (attributes, reason) in [
        ("Acct-Status-Type = Start", "invalid_accounting"),
        ("Acct-Session-Id = 2", "invalid_accounting"),
        (
            "Acct-Status-Type = Tunnel-Start\nAcct-Session-Id = 2",
            "unsupported_accounting_status",
        ),
    ] {
        let output = acct(address, attributes);
        assert!(!output.contains("Received"), "{output}");
        server.wait_for(reason);
    }
    // Each port has its own kind of requests.
    assert!(!acct(authentication, start).contains("Received"));
    server.wait_for("unsupported_code");
    assert!(!radclient(address, login).contains("Received"));
    server.wait_for("unsupported_code");
}

#[test]
#[ignore = "needs a database"]
fn the_name_inside_the_tunnel_is_recorded() {
    let (dir, mut server, address) = setup(&format!("{}{ACCOUNTING}", table("radius", port())));
    let accounting = server.wait_for_address();
    server.wait_for("accounting ready");
    let network = format!(
        "eap=TTLS\nphase2=\"auth=PAP\"\nca_cert=\"{}\"\nanonymous_identity=\"anonymous\"\n\
         identity=\"alice\"\npassword=\"wonderland\"",
        dir.path().join("ca.pem").display()
    );
    let (ok, output) = eapol_test(dir.path(), address, &network, true);
    assert!(ok, "{output}");
    let class = (output.split("Attribute 25 (Class) length=").nth(1))
        .and_then(|rest| rest.split("Value: ").nth(1))
        .and_then(|rest| rest.lines().next())
        .unwrap_or_else(|| panic!("no Class: {output}"));
    let start = format!(
        "Acct-Status-Type = Start, Acct-Session-Id = 1, User-Name = anonymous, Class = 0x{class}"
    );
    report(accounting, "tunnel", &start);
    assert_eq!(rows("tunnel", "user_name"), "alice");
    // As if the key was changed since: the name of the NAS is worse.
    let unknown_key = "Acct-Status-Type = Interim-Update, Acct-Session-Id = 1, \
                       User-Name = anonymous, Class = 0x756c6e613100";
    report(accounting, "tunnel", unknown_key);
    assert_eq!(rows("tunnel", "user_name"), "alice");
    // From another server.
    report(
        accounting,
        "tunnel",
        "Acct-Status-Type = Start, Acct-Session-Id = 2, User-Name = bob, Class = 0x0102",
    );
    assert_eq!(rows("tunnel", "user_name"), "alice\nbob");
}

#[test]
#[ignore = "needs a database"]
fn old_connections_disappear_on_their_own() {
    sql(
        "radius",
        "INSERT INTO ulna_sessions (client, nas, session_id, started_at, updated_at, stopped_at)
         SELECT 'a', 'old', age, now() - interval '99 days', now() - age::interval, stopped
         FROM (VALUES ('31 days', NULL), ('32 days', now() - interval '32 days'),
                      ('29 days', now() - interval '29 days')) AS ages (age, stopped)",
    );
    let (_dir, mut server, _) = start();
    if rows("old", "session_id") != "29 days" {
        server.wait_for("deleted connections older than");
    }
    assert_eq!(rows("old", "session_id"), "29 days");
}
