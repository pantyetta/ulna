//! PEAP with `eapol_test` against the real binary.

use std::path::Path;

use crate::eapol::{eapol_test, eapol_test_with, setup};

pub fn network(dir: &Path, user: &str, password: &str) -> String {
    let dir = dir.display();
    format!(
        "eap=PEAP\nca_cert=\"{dir}/ca.pem\"\nidentity=\"{user}\"\n\
         anonymous_identity=\"anonymous\"\npassword=\"{password}\"\nphase2=\"auth=MSCHAPV2\""
    )
}

#[test]
fn authenticates_with_crypto_binding() {
    let (dir, mut server, address) = setup("");
    // The client insists on it.
    for tls13 in [false, true] {
        for user in ["alice", "windows"] {
            let network = network(dir.path(), user, "wonderland");
            let (ok, output) = eapol_test_with(
                dir.path(),
                address,
                &network,
                tls13,
                "crypto_binding=2",
                &[],
            );
            // eapol_test compares its own key with the one in the Access-Accept.
            assert!(
                ok && output.contains("MPPE keys OK: 1  mismatch: 0"),
                "{output}"
            );
            assert!(
                output.contains("EAP-PEAP: Valid cryptobinding TLV received"),
                "{output}"
            );
            let version = if tls13 { "TLSv1.3" } else { "TLSv1.2" };
            assert!(
                output.contains(&format!("Using TLS version {version}")),
                "{output}"
            );
            let line = server.wait_for("authentication client");
            assert!(
                line.contains("method=\"eap-peap/mschapv2\" result=\"accept\""),
                "{line}"
            );
            assert!(line.contains(&format!("user=\"{user}\"")), "{line}");
        }
    }
}

#[test]
fn refuses_wrong_logins_without_telling_why() {
    let (dir, mut server, address) = setup("");
    for tls13 in [false, true] {
        for (user, password, reason) in [
            ("alice", "wrong", "wrong_password"),
            ("nobody", "wonderland", "unknown_user"),
            ("hashed", "wonderland", "incompatible_password"),
        ] {
            let network = network(dir.path(), user, password);
            let (ok, output) = eapol_test(dir.path(), address, &network, tls13);
            assert!(!ok && output.contains("code=3 (Access-Reject)"), "{output}");
            assert!(
                output.contains("E=691 R=0"),
                "the same for everyone: {output}"
            );
            let line = server.wait_for("authentication client");
            assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
            assert!(line.contains(&format!("user=\"{user}\"")), "{line}");
        }
    }
}
