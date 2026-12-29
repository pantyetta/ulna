//! EAP-TTLS with `eapol_test` against the real binary.

use std::path::Path;

use crate::eapol::{eapol_test, setup};

fn network(dir: &Path, user: &str, password: &str, inner: &str) -> String {
    let dir = dir.display();
    // `identity` is the inner one; the outer comes from `anonymous_identity`.
    format!(
        "eap=TTLS\nca_cert=\"{dir}/ca.pem\"\nidentity=\"{user}\"\n\
         anonymous_identity=\"anonymous\"\npassword=\"{password}\"\nphase2=\"{inner}\""
    )
}

#[test]
fn authenticates_with_every_inner_method() {
    let (dir, mut server, address) = setup("");
    for tls13 in [false, true] {
        for (user, inner, method) in [
            ("alice", "auth=PAP", "pap"),
            ("hashed", "auth=PAP", "pap"),
            ("alice", "auth=CHAP", "chap"),
            ("alice", "autheap=MD5", "md5"),
        ] {
            let network = network(dir.path(), user, "wonderland", inner);
            let (ok, output) = eapol_test(dir.path(), address, &network, tls13);
            // eapol_test compares its own key with the one in the Access-Accept.
            assert!(
                ok && output.contains("MPPE keys OK: 1  mismatch: 0"),
                "{output}"
            );
            let version = if tls13 { "TLSv1.3" } else { "TLSv1.2" };
            assert!(
                output.contains(&format!("Using TLS version {version}")),
                "{output}"
            );
            let line = server.wait_for("authentication client");
            let expected = format!("method=\"eap-ttls/{method}\" result=\"accept\"");
            assert!(line.contains(&expected), "{line}");
            assert!(line.contains(&format!("user=\"{user}\"")), "{line}");
        }
    }
}

#[test]
fn refuses_wrong_logins_and_names_who_tried() {
    let (dir, mut server, address) = setup("");
    for (user, password, inner, reason) in [
        ("alice", "wrong", "auth=PAP", "wrong_password"),
        ("alice", "wrong", "auth=CHAP", "wrong_password"),
        ("alice", "wrong", "autheap=MD5", "wrong_password"),
        ("nobody", "wonderland", "auth=PAP", "unknown_user"),
        ("hashed", "wonderland", "auth=CHAP", "cleartext_required"),
        // Not supported.
        ("alice", "wonderland", "auth=MSCHAPV2", "unsupported_method"),
    ] {
        let network = network(dir.path(), user, password, inner);
        let (ok, output) = eapol_test(dir.path(), address, &network, true);
        assert!(!ok && output.contains("code=3 (Access-Reject)"), "{output}");
        let line = server.wait_for("authentication client");
        assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
        if reason != "unsupported_method" {
            assert!(line.contains(&format!("user=\"{user}\"")), "{line}");
        }
    }
}
