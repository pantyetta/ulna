//! Which VLAN clients are told, with `radclient` and `eapol_test`.

use std::fs;

use crate::{
    eapol::{DEVICE, eapol_test, eapol_test_with, setup},
    radclient::radclient,
    server::Server,
};

/// As eapol_test prints an Access-Accept: Tunnel-Private-Group-ID with tag 0.
fn group(vlan: &str) -> String {
    let digits: String = vlan.bytes().map(|c| format!("{c:02x}")).collect();
    format!(
        "(Tunnel-Private-Group-Id) length={}\n      Value: 00{digits}",
        vlan.len() + 3
    )
}

#[test]
fn passwords_and_devices_lead_to_a_vlan() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ulna.toml");
    fs::write(
        &path,
        "[server]\nlisten = [\"127.0.0.1:0\"]\n\
         [[clients]]\nname = \"switch\"\naddress = \"127.0.0.1\"\n\
         secret = \"0123456789abcdef\"\nmac_authentication = true\n\
         [[users]]\nname = \"staff\"\npassword = \"s3cret\"\nvlan = 10\n\
         [[users]]\nname = \"anywhere\"\npassword = \"s3cret\"\n\
         [[devices]]\nmac = \"02:00:5e:00:53:01\"\nvlan = 4094\n",
    )
    .unwrap();
    let mut server = Server::start(&path);
    let address = server.wait_for_address();
    let device = "User-Name = 02005e005301\nUser-Password = 02005e005301\n\
                  Calling-Station-Id = 02-00-5E-00-53-01";
    for (login, vlan) in [
        ("User-Name = staff\nUser-Password = s3cret", "10"),
        ("User-Name = staff\nCHAP-Password = s3cret", "10"),
        (device, "4094"),
    ] {
        let output = radclient(address, login);
        for expected in [
            "Received Access-Accept",
            "Tunnel-Type:0 = VLAN",
            "Tunnel-Medium-Type:0 = IEEE-802",
            &format!("Tunnel-Private-Group-Id:0 = \"{vlan}\""),
        ] {
            assert!(output.contains(expected), "{expected}: {output}");
        }
        server.wait_for(&format!("vlan={vlan}"));
    }
    for (login, reply) in [
        ("User-Name = anywhere\nUser-Password = s3cret", "Accept"),
        ("User-Name = staff\nUser-Password = wrong", "Reject"),
    ] {
        let output = radclient(address, login);
        assert!(
            output.contains(&format!("Received Access-{reply}")),
            "{output}"
        );
        assert!(!output.contains("Tunnel-"), "{output}");
    }
}

#[test]
fn eap_uses_the_vlan_of_the_user_inside_the_tunnel() {
    let (dir, mut server, address) = setup("");
    let path = dir.path().join("ulna.toml");
    let text = fs::read_to_string(&path).unwrap();
    let text = text
        .replace("name = \"alice\"\n", "name = \"alice\"\nvlan = 10\n")
        .replace("name = \"windows\"\n", "name = \"windows\"\nvlan = 20\n")
        .replace("[[devices]]\n", "[[devices]]\nvlan = 30\n");
    fs::write(&path, text).unwrap();
    server.signal("-HUP");
    server.wait_for("configuration reloaded");
    let ca = dir.path().join("ca.pem");
    let network = |method: &str, outer: &str, password: &str| {
        format!(
            "{method}\nca_cert=\"{}\"\nanonymous_identity=\"{outer}\"\n\
             identity=\"alice\"\npassword=\"{password}\"",
            ca.display()
        )
    };
    for method in [
        "eap=PEAP\nphase2=\"auth=MSCHAPV2\"",
        "eap=TTLS\nphase2=\"auth=PAP\"",
    ] {
        // The outer name is another user, who has another VLAN.
        let right = network(method, "windows", "wonderland");
        let (ok, output) = eapol_test(dir.path(), address, &right, true);
        assert!(ok, "{output}");
        assert_eq!(
            output.matches("(Tunnel-Private-Group-Id)").count(),
            1,
            "{output}"
        );
        assert!(output.contains(&group("10")), "{output}");
        let wrong = network(method, "windows", "wrong");
        let (ok, output) = eapol_test(dir.path(), address, &wrong, true);
        assert!(!ok && !output.contains("(Tunnel-"), "{output}");
    }
    let plain = DEVICE.replace(':', "");
    let device = format!("eap=MD5\nidentity=\"{plain}\"\npassword=\"{plain}\"");
    let arguments = ["-n", "-M", DEVICE];
    let (ok, output) = eapol_test_with(dir.path(), address, &device, true, "", &arguments);
    assert!(ok && output.contains(&group("30")), "{output}");
}
