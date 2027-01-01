//! When the certificates and CRLs in use end, for the metrics. TLS checks
//! certificates itself; here only one date is read, from files of the operator.

use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, pem::PemObject};
use ulna_telemetry::metrics::CertificateExpiry;

const INTEGER: u8 = 0x02;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
/// `[0]`, the version of a certificate.
const VERSION: u8 = 0xa0;

/// Of one part of the server. In seconds since 1970.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expiry {
    certificate: Option<i64>,
    crl: Option<i64>,
}

impl Expiry {
    /// From PEM files. What ends first counts: a chain needs all its
    /// certificates, and an old CRL refuses everyone it is for.
    pub fn new<'a>(chain: &[u8], crls: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let certificates = CertificateDer::pem_slice_iter(chain).flatten();
        let crls = (crls.into_iter()).flat_map(CertificateRevocationListDer::pem_slice_iter);
        Self {
            certificate: certificates.filter_map(|c| not_after(&c)).min(),
            crl: crls.flatten().filter_map(|c| next_update(&c)).min(),
        }
    }

    pub fn of(self, used_for: &'static str) -> impl Iterator<Item = CertificateExpiry> {
        let files = [("certificate", self.certificate), ("crl", self.crl)];
        files
            .into_iter()
            .filter_map(move |(file, at)| at.map(|at| CertificateExpiry { file, used_for, at }))
    }
}

/// RFC 5280 section 4.1.
fn not_after(certificate: &[u8]) -> Option<i64> {
    let mut fields = signed(certificate)?.filter(|(tag, _)| *tag != VERSION);
    // After the serial number, the algorithm and the issuer.
    let (_, validity) = fields.nth(3)?;
    let (tag, text) = Fields(validity).nth(1)?;
    time(tag, text)
}

/// RFC 5280 section 5.1. May be missing.
fn next_update(crl: &[u8]) -> Option<i64> {
    let mut fields = signed(crl)?.filter(|(tag, _)| *tag != INTEGER);
    // After the algorithm, the issuer and the time of this update.
    let (tag, text) = fields.nth(3)?;
    time(tag, text)
}

/// The fields of the part that is signed.
fn signed(der: &[u8]) -> Option<Fields<'_>> {
    let inside = |der| match Fields(der).next()? {
        (SEQUENCE, content) => Some(content),
        _ => None,
    };
    Some(Fields(inside(inside(der)?)?))
}

/// Tags and contents, one after another. Ends where the data makes no sense.
struct Fields<'a>(&'a [u8]);

impl<'a> Iterator for Fields<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[tag, first], mut rest) = self.0.split_first_chunk()?;
        let mut length = usize::from(first);
        if first >= 0x80 {
            let (bytes, after) = rest.split_at_checked(length - 0x80)?;
            if bytes.len() > 4 {
                return None;
            }
            length = bytes.iter().fold(0, |sum, b| sum << 8 | usize::from(*b));
            rest = after;
        }
        let (content, after) = rest.split_at_checked(length)?;
        self.0 = after;
        Some((tag, content))
    }
}

/// `YYMMDDHHMMSSZ`, or the same with four digits for the year.
fn time(tag: u8, text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match tag {
        UTC_TIME => {
            let (year, rest) = text.split_at_checked(2)?;
            let year: i64 = year.parse().ok()?;
            (if year < 50 { 2000 + year } else { 1900 + year }, rest)
        }
        GENERALIZED_TIME => {
            let (year, rest) = text.split_at_checked(4)?;
            (year.parse().ok()?, rest)
        }
        _ => return None,
    };
    if rest.len() != 10 {
        return None;
    }
    let part = |at: usize| rest.get(at..at + 2)?.parse::<i64>().ok();
    let (month, day) = (part(0)?, part(2)?);
    let (hour, minute, second) = (part(4)?, part(6)?, part(8)?);
    Some(((days(year, month, day) * 24 + hour) * 60 + minute) * 60 + second)
}

/// Since 1970. Years begin in March here, so that a leap day is the last.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    year * 365 + leap_days + (month * 153 + 2) / 5 + day - 1 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_of_both_kinds() {
        for (tag, text, expected) in [
            (UTC_TIME, "700101000000Z", Some(0)),
            (UTC_TIME, "491231235959Z", Some(2_524_607_999)),
            (UTC_TIME, "500101000000Z", Some(-631_152_000)),
            (GENERALIZED_TIME, "20240229120000Z", Some(1_709_208_000)),
            (GENERALIZED_TIME, "20500101000000Z", Some(2_524_608_000)),
            (UTC_TIME, "20500101000000Z", None),
            (UTC_TIME, "70010100000Z", None),
            (UTC_TIME, "7001010000+1Z", None),
            (UTC_TIME, "700101000000", None),
            (SEQUENCE, "700101000000Z", None),
        ] {
            assert_eq!(time(tag, text.as_bytes()), expected, "{text}");
        }
    }

    #[test]
    fn the_first_of_a_chain_to_end() {
        let until = |year| {
            let mut params = rcgen::CertificateParams::new(vec!["a.example".into()]).unwrap();
            params.not_after = rcgen::date_time_ymd(year, 3, 1);
            let key = rcgen::KeyPair::generate().unwrap();
            params.self_signed(&key).unwrap().pem()
        };
        let chain = until(2031) + &until(2030) + &until(2055);
        let expiry = Expiry::new(chain.as_bytes(), []);
        assert_eq!(expiry.certificate, Some(1_898_553_600));
        assert_eq!(expiry.crl, None);
    }

    #[test]
    fn the_next_update_of_a_crl() {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let issuer = rcgen::Issuer::new(params, rcgen::KeyPair::generate().unwrap());
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2026, 1, 1),
            next_update: rcgen::date_time_ymd(2030, 3, 1),
            crl_number: 1.into(),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let crl = crl.signed_by(&issuer).unwrap().pem().unwrap();
        let expiry = Expiry::new(b"", [crl.as_bytes()]);
        assert_eq!(expiry.crl, Some(1_898_553_600));
    }

    #[test]
    fn nonsense_has_no_end() {
        for der in [
            &b""[..],
            &[0x30],
            &[0x30, 0x80],
            &[0x30, 0x85, 1, 1, 1, 1, 1],
            &[0x30, 0x84, 255, 255, 255, 255],
            &[0x30, 2, 0x30, 0],
        ] {
            assert_eq!(not_after(der), None);
            assert_eq!(next_update(der), None);
        }
    }
}
