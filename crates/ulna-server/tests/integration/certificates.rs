//! Certificates for tests, as PEM files in a directory.

use std::{fs, path::Path};

use rcgen::*;

pub struct Ca(Certificate, Issuer<'static, KeyPair>);

pub fn ca(dir: &Path, name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let certificate = p.self_signed(&key).unwrap();
    fs::write(dir.join(format!("{name}.pem")), certificate.pem()).unwrap();
    Ca(certificate, Issuer::new(p, key))
}

/// For `<name>.example`, as a server or a client.
pub fn leaf(dir: &Path, ca: &Ca, name: &str, serial: u64) {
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

/// Revokes certificates by their serial numbers.
pub fn crl(dir: &Path, ca: &Ca, serials: &[u64]) {
    let revoked = |&serial: &u64| RevokedCertParams {
        serial_number: serial.into(),
        revocation_time: date_time_ymd(2020, 1, 1),
        reason_code: None,
        invalidity_date: None,
    };
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2100, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: serials.iter().map(revoked).collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let pem = crl.signed_by(&ca.1).unwrap().pem().unwrap();
    fs::write(dir.join("ca.crl"), pem).unwrap();
}
