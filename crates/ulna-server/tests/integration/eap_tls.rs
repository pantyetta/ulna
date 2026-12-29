//! EAP-TLS with `eapol_test` against the real binary.

use std::path::Path;

use crate::eapol::{eapol_test, setup};

/// Who the client is, and whose server it trusts.
pub fn network(dir: &Path, user: &str, trusted: &str) -> String {
    let dir = dir.display();
    format!(
        "eap=TLS\nidentity=\"anonymous\"\nca_cert=\"{dir}/{trusted}.pem\"\n\
         client_cert=\"{dir}/{user}.pem\"\nprivate_key=\"{dir}/{user}.key\""
    )
}

#[test]
fn authenticates_with_tls12_and_tls13() {
    let (dir, mut server, address) = setup("");
    for (tls13, version) in [(false, "TLSv1.2"), (true, "TLSv1.3")] {
        let (ok, output) = eapol_test(
            dir.path(),
            address,
            &network(dir.path(), "good", "ca"),
            tls13,
        );
        // eapol_test compares its own key with the one in the Access-Accept.
        assert!(
            ok && output.contains("MPPE keys OK: 1  mismatch: 0"),
            "{output}"
        );
        assert!(
            output.contains(&format!("Using TLS version {version}")),
            "{output}"
        );
        let line = server.wait_for("authentication client");
        assert!(
            line.contains("method=\"eap-tls\" result=\"accept\""),
            "{line}"
        );
        assert!(
            line.contains("user=\"good.example\""),
            "the verified name, not the claimed one: {line}"
        );
    }
}

#[test]
fn refuses_bad_certificates() {
    let (dir, mut server, address) = setup("");
    for tls13 in [false, true] {
        for user in ["revoked", "stranger"] {
            let (ok, output) =
                eapol_test(dir.path(), address, &network(dir.path(), user, "ca"), tls13);
            assert!(!ok && output.contains("code=3 (Access-Reject)"), "{output}");
            let line = server.wait_for("authentication client");
            assert!(
                line.contains("reason=\"certificate_rejected\"") && line.contains("detail="),
                "{line}"
            );
        }
        // A client that does not trust the server.
        let (ok, output) = eapol_test(
            dir.path(),
            address,
            &network(dir.path(), "good", "other-ca"),
            tls13,
        );
        assert!(!ok, "{output}");
        server.wait_for("reason=\"tls_failed\"");
    }
}
