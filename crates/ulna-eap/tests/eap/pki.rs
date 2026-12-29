//! Certificates for the tests.

use rcgen::*;

pub struct Ca {
    pub certificate: Certificate,
    pub issuer: Issuer<'static, KeyPair>,
}

pub struct Leaf {
    pub certificate: Certificate,
    pub key: KeyPair,
}

pub fn ca(name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let certificate = p.self_signed(&key).unwrap();
    Ca {
        certificate,
        issuer: Issuer::new(p, key),
    }
}

pub fn leaf(ca: &Ca, name: &str, usage: ExtendedKeyUsagePurpose, serial: u64) -> Leaf {
    let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
    p.extended_key_usages = vec![usage];
    p.serial_number = Some(serial.into());
    let key = KeyPair::generate().unwrap();
    Leaf {
        certificate: p.signed_by(&key, &ca.issuer).unwrap(),
        key,
    }
}

pub fn crl(ca: &Ca, revoked: u64, next_update: i32) -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(next_update, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: revoked.into(),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca.issuer)
    .unwrap()
    .pem()
    .unwrap()
}
