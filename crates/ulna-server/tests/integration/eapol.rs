//! `eapol_test`, the test client of wpa_supplicant, and a server for it.

use std::{fs, net::SocketAddr, path::Path, process::Command};

use rcgen::*;
use tempfile::TempDir;

use crate::server::Server;

const SECRET: &str = "0123456789abcdef";
pub const DEVICE: &str = "02:00:5e:00:53:01";

struct Ca(Certificate, Issuer<'static, KeyPair>);

fn ca(dir: &Path, name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let certificate = p.self_signed(&key).unwrap();
    fs::write(dir.join(format!("{name}.pem")), certificate.pem()).unwrap();
    Ca(certificate, Issuer::new(p, key))
}

fn leaf(dir: &Path, ca: &Ca, name: &str, serial: u64) {
    let mut p = CertificateParams::new(vec![format!("{name}.example")]).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    p.serial_number = Some(serial.into());
    let key = KeyPair::generate().unwrap();
    // The CA is included so that messages need several fragments.
    let chain = p.signed_by(&key, &ca.1).unwrap().pem() + &ca.0.pem();
    fs::write(dir.join(format!("{name}.pem")), chain).unwrap();
    fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
}

/// Certificates in a directory: good, revoked and stranger (another CA).
pub fn setup(telemetry: &str) -> (TempDir, Server, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (own, other) = (ca(d, "ca"), ca(d, "other-ca"));
    leaf(d, &own, "server", 1);
    leaf(d, &own, "good", 2);
    leaf(d, &own, "revoked", 3);
    leaf(d, &other, "stranger", 4);
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2100, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: 3.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    fs::write(
        d.join("ca.crl"),
        crl.signed_by(&own.1).unwrap().pem().unwrap(),
    )
    .unwrap();
    let hash = ulna_auth::hash_password(b"wonderland").unwrap();
    let nt = ulna_auth::nt_hash("wonderland").unwrap();
    let config = format!(
        r#"
[server]
listen = ["127.0.0.1:0"]

[telemetry]
include_user_name = true
{telemetry}

[[clients]]
name = "ap"
address = "127.0.0.1"
secret = "{SECRET}"
mac_authentication = true

[[devices]]
mac = "{DEVICE}"

[[users]]
name = "alice"
password = "wonderland"

[[users]]
name = "hashed"
password_hash = "{hash}"

[[users]]
name = "windows"
nt_hash = "{nt}"

[eap]
methods = ["ttls", "peap", "tls"]
certificate_file = "server.pem"
private_key_file = "server.key"
fragment_size = 500

[eap.tls]
client_ca_file = "ca.pem"
crl_files = ["ca.crl"]
"#
    );
    fs::write(d.join("ulna.toml"), config).unwrap();
    let mut server = Server::start(&d.join("ulna.toml"));
    let address = server.wait_for_address();
    (dir, server, address)
}

/// Runs one authentication with the settings of a wpa_supplicant network.
pub fn eapol_test(dir: &Path, address: SocketAddr, network: &str, tls13: bool) -> (bool, String) {
    eapol_test_with(dir, address, network, tls13, "", &[])
}

/// Adds `options` to the "phase1" setting, and `arguments` to the command line.
pub fn eapol_test_with(
    dir: &Path,
    address: SocketAddr,
    network: &str,
    tls13: bool,
    options: &str,
    arguments: &[&str],
) -> (bool, String) {
    let conf = dir.join("eapol_test.conf");
    let flag = u8::from(!tls13);
    fs::write(
        &conf,
        format!(
            "network={{\nkey_mgmt=WPA-EAP\nfragment_size=400\n\
             phase1=\"tls_disable_tlsv1_3={flag} {options}\"\n{network}\n}}\n"
        ),
    )
    .unwrap();
    let out = Command::new("eapol_test")
        .arg("-c")
        .arg(conf)
        .args([
            "-a",
            "127.0.0.1",
            "-p",
            &address.port().to_string(),
            "-s",
            SECRET,
            "-t",
            "10",
        ])
        .args(arguments)
        .output()
        .expect("eapol_test is required: run `mise bootstrap packages apply`");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}
