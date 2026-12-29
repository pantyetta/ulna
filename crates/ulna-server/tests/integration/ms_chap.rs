//! MS-CHAP-V2 with `radclient`, which decrypts the keys.

use std::fs;

use crate::{radclient::radclient, server::Server};

/// RFC 2759 section 9.2.
const CHALLENGE: &str = "5b5d7c7d7b3f2f3e3c2c602132262628";
const PEER_CHALLENGE: &str = "21402324255e262a28295f2b3a337c7e";
const NT_RESPONSE: &str = "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df";

#[test]
fn a_vpn_server_gets_the_keys_of_the_rfc_example() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    // The hash that the RFC gives for "clientPass".
    fs::write(
        &path,
        "[server]\nlisten = [\"127.0.0.1:0\"]\n\
         [[clients]]\nname = \"vpn\"\naddress = \"127.0.0.1\"\nsecret = \"0123456789abcdef\"\n\
         [[users]]\nname = \"User\"\nnt_hash = \"44ebba8d5312b8d611474411f56989ae\"\n",
    )
    .unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();
    let login = |challenge: &str| {
        format!(
            "User-Name = User\nMS-CHAP-Challenge = 0x{challenge}\n\
             MS-CHAP2-Response = 0x0700{PEER_CHALLENGE}0000000000000000{NT_RESPONSE}"
        )
    };

    let output = radclient(address, &login(CHALLENGE));
    let proof: String = (b"\x07S=407A5589115FD0D6209F510FE9C04566932CDA56".iter())
        .map(|octet| format!("{octet:02x}"))
        .collect();
    for expected in [
        "Received Access-Accept",
        &format!("MS-CHAP2-Success = 0x{proof}"),
        "MS-MPPE-Encryption-Policy = Encryption-Allowed",
        // The S bit in the figure of RFC 2548 section 2.4.5: 128 bits only.
        "MS-MPPE-Encryption-Types = 4",
        // RFC 3079 section 3.5.3. The other key was computed from the text of
        // section 3.4 with a separate program.
        "MS-MPPE-Send-Key = 0x8b7cdc149b993a1ba118cb153f56dccb",
        "MS-MPPE-Recv-Key = 0xd5f0e9521e3ea9589645e86051c82226",
    ] {
        assert!(output.contains(expected), "{expected}: {output}");
    }
    server.wait_for("method=\"mschapv2\" result=\"accept\" reason=\"ok\"");

    let output = radclient(address, &login(&"0".repeat(32)));
    assert!(output.contains("Received Access-Reject"), "{output}");
    assert!(
        output.contains("MS-CHAP-Error = \"\\007E=691 R=0 C="),
        "{output}"
    );
    server.wait_for("method=\"mschapv2\" result=\"reject\" reason=\"wrong_password\"");
}
