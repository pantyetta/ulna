//! What the API makes, used by the real RADIUS server.

use std::{
    fs,
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

use serde_json::json;

use crate::{
    api::{Api, database},
    program::{Program, piped, setting},
};

const NAS_SECRET: &str = "secret of the switch";

/// Asks the RADIUS server as the switch that the API made.
fn radclient(address: &str, kind: &str, attributes: &str) -> String {
    let mut command = Command::new("radclient");
    command.args(["-x", "-r", "1", "-t", "1", address, kind, NAS_SECRET]);
    piped(
        &mut command,
        &format!("{attributes}\nMessage-Authenticator = 0x00\n"),
    )
}

#[test]
#[ignore = "needs a database"]
fn ulna_accepts_what_the_api_made() {
    let mut api = Api::start();
    let config = api.dir.path().join("ulna.toml");
    let database = database("ulna:read-only");
    fs::write(
        &config,
        format!("[server]\nlisten = [\"127.0.0.1:0\"]\n{database}"),
    )
    .unwrap();
    let mut ulna = Program::start(&setting("ULNA_TEST_SERVER"), &config);
    let radius = ulna.address();

    let switch = json!({
        "address": "127.0.0.1", "secret": NAS_SECRET, "mac_authentication": true
    });
    assert_eq!(api.call("PUT", "/v1/clients/switch", &switch).0, 201);
    let start = Instant::now();
    while !radclient(&radius, "status", "").contains("Received Access-Accept") {
        assert!(start.elapsed() < Duration::from_secs(15), "{}", ulna.seen);
        sleep(Duration::from_millis(100));
    }

    let user = "/v1/users/%E5%B1%B1%E7%94%B0%2F1";
    let name = "User-Name = \"山田/1\"";
    let login = |password: &str| {
        let output = radclient(
            &radius,
            "auth",
            &format!("{name}\nUser-Password = {password}"),
        );
        output.contains("Received Access-Accept")
    };
    let chap = format!("{name}\nCHAP-Password = third");
    assert_eq!(api.call("PUT", user, &json!({"password": "first"})).0, 201);
    assert!(login("first") && !login("second"));
    // The way it is stored stays until the request names another.
    for storage in ["nt_hash", "cleartext"] {
        let change = json!({"password": "second", "storage": storage});
        assert_eq!(api.call("PATCH", user, &change).1["storage"], storage);
        assert!(login("second"));
        let (_, changed) = api.call("PATCH", user, &json!({"password": "third"}));
        assert_eq!(changed["storage"], storage);
        assert!(login("third") && !login("second"));
        let accepted = radclient(&radius, "auth", &chap).contains("Received Access-Accept");
        assert_eq!(accepted, storage == "cleartext");
    }
    let (_, changed) = api.call("PATCH", user, &json!({"vlan": 20}));
    let expected = json!({"name": "山田/1", "storage": "cleartext", "vlan": 20});
    assert_eq!(changed, expected);
    let output = radclient(&radius, "auth", &format!("{name}\nUser-Password = third"));
    assert!(
        output.contains("Tunnel-Private-Group-Id:0 = \"20\""),
        "{output}"
    );
    assert_eq!(api.curl("DELETE", user, "", &[]).0, 204);
    assert!(!login("third"));

    let device = "User-Name = 02005e005301\nUser-Password = 02005e005301\n\
                  Calling-Station-Id = 02-00-5E-00-53-01";
    let (status, made) = api.call("PUT", "/v1/devices/0200.5E00.5301", &json!({"vlan": 30}));
    assert_eq!((status, &made["mac"]), (201, &json!("02:00:5e:00:53:01")));
    let output = radclient(&radius, "auth", device);
    assert!(
        output.contains("Tunnel-Private-Group-Id:0 = \"30\""),
        "{output}"
    );

    let audit = api.program.wait_for("kind=\"device\"");
    for expected in [
        "ulna_api::audit",
        "token=\"tests\"",
        "action=\"create\"",
        "02:00:5e:00:53:01",
    ] {
        assert!(audit.contains(expected), "{audit}");
    }
    let log = &api.program.seen;
    assert!(log.contains("山田/1"), "{log}");
    for secret in [
        "first",
        "second",
        "third",
        NAS_SECRET,
        &api.token,
        "may-write",
    ] {
        assert!(!log.contains(secret), "{secret} in {log}");
    }
}
