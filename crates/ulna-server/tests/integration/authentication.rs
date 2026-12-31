//! PAP and CHAP with `radclient` against the real binary.

use std::fs;

use crate::{radclient::radclient, server::Server};

#[test]
fn radclient_authenticates_with_pap_and_chap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    let config = |include_user_name| {
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n[telemetry]\ninclude_user_name = {include_user_name}\n\
             [[clients]]\nname = \"test\"\naddress = \"127.0.0.1\"\nsecret = \"0123456789abcdef\"\n\
             [[users]]\nname = \"alice\"\npassword = \"s3cret\"\n"
        )
    };
    fs::write(&path, config(false)).unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();

    for (attributes, code, log) in [
        (
            "User-Name = alice\nUser-Password = wrong",
            "Reject",
            "reason=\"wrong_password\"",
        ),
        (
            "User-Name = alice\nUser-Password = s3cret",
            "Accept",
            "method=\"pap\" result=\"accept\" reason=\"ok\"",
        ),
        (
            "User-Name = nobody\nUser-Password = s3cret",
            "Reject",
            "reason=\"unknown_user\"",
        ),
        (
            "User-Name = alice\nCHAP-Password = s3cret",
            "Accept",
            "method=\"chap\" result=\"accept\"",
        ),
        (
            "User-Name = alice\nCHAP-Password = wrong",
            "Reject",
            "reason=\"wrong_password\"",
        ),
    ] {
        let output = radclient(address, attributes);
        assert!(
            output.contains(&format!("Received Access-{code}")),
            "{attributes}: {output}"
        );
        let line = server.wait_for(log);
        assert!(
            !line.contains("alice") && !line.contains("nobody"),
            "user name leaked: {line}"
        );
    }

    fs::write(&path, config(true)).unwrap();
    server.signal("-HUP");
    server.wait_for("configuration reloaded");
    radclient(address, "User-Name = alice\nUser-Password = s3cret");
    server.wait_for("user=\"alice\"");
    assert!(!server.seen.contains("s3cret"));
}
