//! MAC authentication, with `radclient` and `eapol_test` as the switch.

use crate::{
    eapol::{DEVICE, eapol_test_with, setup},
    radclient::radclient,
};

const PLAIN: &str = "02005e005301";

#[test]
fn a_switch_may_use_pap_or_chap() {
    let (_dir, mut server, address) = setup("");
    let station = "Calling-Station-Id = 02-00-5E-00-53-01";
    for (kind, method) in [("User", "pap"), ("CHAP", "chap")] {
        let login = format!("User-Name = {PLAIN}\n{kind}-Password = {PLAIN}");
        let output = radclient(address, &format!("{login}\n{station}"));
        assert!(output.contains("Received Access-Accept"), "{output}");
        server.wait_for(&format!("method=\"mac/{method}\" result=\"accept\""));
        // Typed by a person at another device.
        let output = radclient(
            address,
            &format!("{login}\nCalling-Station-Id = 02-00-00-00-00-01"),
        );
        assert!(output.contains("Received Access-Reject"), "{output}");
        server.wait_for("reason=\"mac_mismatch\"");
    }
    // The same client also serves users.
    let output = radclient(address, "User-Name = alice\nUser-Password = wonderland");
    assert!(output.contains("Received Access-Accept"), "{output}");
}

#[test]
fn a_switch_may_use_eap_md5() {
    let (dir, mut server, address) = setup("");
    let mut run = |name: &str, password: &str, station: &str| {
        let network = format!("eap=MD5\nidentity=\"{name}\"\npassword=\"{password}\"");
        let arguments = ["-n", "-M", station];
        let (ok, output) = eapol_test_with(dir.path(), address, &network, true, "", &arguments);
        assert!(!output.contains("MS-MPPE"), "{output}");
        (ok, server.wait_for("authentication client"))
    };
    let (ok, line) = run(PLAIN, PLAIN, DEVICE);
    assert!(ok, "{line}");
    assert!(
        line.contains("method=\"mac/eap-md5\" result=\"accept\""),
        "{line}"
    );
    assert!(line.contains(&format!("user=\"{PLAIN}\"")), "{line}");
    for (name, password, station, reason) in [
        (PLAIN, "wrong", DEVICE, "wrong_password"),
        (PLAIN, PLAIN, "02:00:00:00:00:01", "mac_mismatch"),
        (
            "02005e005302",
            "02005e005302",
            "02:00:5e:00:53:02",
            "unknown_device",
        ),
        // A user, to whom MD5 is not offered.
        ("alice", "wonderland", DEVICE, "method_refused"),
    ] {
        let (ok, line) = run(name, password, station);
        assert!(
            !ok && line.contains(&format!("reason=\"{reason}\"")),
            "{line}"
        );
    }
}

#[test]
fn a_device_is_not_a_user() {
    // The right MAC address, inside the tunnels meant for people.
    let (dir, mut server, address) = setup("");
    let ca = dir.path().join("ca.pem");
    for method in [
        "eap=TTLS\nphase2=\"auth=PAP\"",
        "eap=PEAP\nphase2=\"auth=MSCHAPV2\"",
    ] {
        let network = format!(
            "{method}\nca_cert=\"{}\"\nanonymous_identity=\"anonymous\"\n\
             identity=\"{PLAIN}\"\npassword=\"{PLAIN}\"",
            ca.display()
        );
        let arguments = ["-M", DEVICE];
        let (ok, output) = eapol_test_with(dir.path(), address, &network, true, "", &arguments);
        assert!(!ok, "{output}");
        server.wait_for("reason=\"unknown_user\"");
    }
}
