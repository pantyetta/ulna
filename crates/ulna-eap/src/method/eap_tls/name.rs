//! The name in a certificate, for logs and records. Nothing is decided with
//! it: rustls has verified the certificate before.

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
/// UTF8String, PrintableString and IA5String.
const TEXTS: [u8; 3] = [0x0c, 0x13, 0x16];
/// In the certificate, `[0] version` and `[3] extensions`.
const VERSION: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa3;
/// In subjectAltName, `[1] rfc822Name` and `[2] dNSName`.
const NAMES: [u8; 2] = [0x81, 0x82];

/// 2.5.4.3
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// 2.5.29.17
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// The first e-mail address or DNS name, otherwise the Common Name.
pub fn name(certificate: &[u8]) -> Option<String> {
    let mut fields = Der(Der(Der(certificate).expect(SEQUENCE)?).expect(SEQUENCE)?)
        .skip_while(|(tag, _)| *tag == VERSION);
    // serialNumber, signature, issuer, validity, subject
    let (_, subject) = fields.nth(4)?;
    let extensions = fields.find(|(tag, _)| *tag == EXTENSIONS);
    extensions
        .and_then(|(_, extensions)| alternative_name(extensions))
        .or_else(|| common_name(subject))
}

fn alternative_name(extensions: &[u8]) -> Option<String> {
    let names = Der(Der(extensions).expect(SEQUENCE)?).find_map(|(_, extension)| {
        let mut parts = Der(extension);
        (parts.expect(OID)? == SUBJECT_ALT_NAME).then_some(())?;
        // Maybe after a BOOLEAN that says whether it is critical.
        parts.find(|(tag, _)| *tag == OCTET_STRING)
    })?;
    Der(Der(names.1).expect(SEQUENCE)?)
        .filter(|(tag, _)| NAMES.contains(tag))
        .find_map(|(_, name)| text(name))
}

fn common_name(subject: &[u8]) -> Option<String> {
    Der(subject)
        .filter(|(tag, _)| *tag == SET)
        .flat_map(|(_, set)| Der(set))
        .find_map(|(_, attribute)| {
            let mut parts = Der(attribute);
            (parts.expect(OID)? == COMMON_NAME).then_some(())?;
            let (tag, value) = parts.next()?;
            TEXTS.contains(&tag).then(|| text(value)).flatten()
        })
}

fn text(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?;
    let is_usable = !text.is_empty() && !text.contains(char::is_control);
    is_usable.then(|| text.to_owned())
}

/// The elements one after the other, as tag and contents. Ends at the first
/// that is not complete.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn expect(&mut self, wanted: u8) -> Option<&'a [u8]> {
        self.next()
            .filter(|(tag, _)| *tag == wanted)
            .map(|(_, contents)| contents)
    }
}

impl<'a> Iterator for Der<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[tag, first], mut rest) = self.0.split_first_chunk()?;
        let mut length = usize::from(first);
        if first >= 0x80 {
            // No certificate is longer than three octets can say.
            let octets = rest.split_at_checked(length - 0x80)?;
            if !(1..=3).contains(&octets.0.len()) {
                return None;
            }
            length = (octets.0.iter()).fold(0, |sum, octet| (sum << 8) | usize::from(*octet));
            rest = octets.1;
        }
        let (contents, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        Some((tag, contents))
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, DnValue, KeyPair, SanType};

    use super::*;

    fn certificate(names: Vec<SanType>, common_name: Option<DnValue>) -> Vec<u8> {
        let mut parameters = CertificateParams::default();
        parameters.subject_alt_names = names;
        parameters.distinguished_name = rcgen::DistinguishedName::new();
        let organization = "x".repeat(200);
        (parameters.distinguished_name).push(DnType::OrganizationName, organization);
        if let Some(name) = common_name {
            parameters.distinguished_name.push(DnType::CommonName, name);
        }
        let key = KeyPair::generate().unwrap();
        parameters.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn alternative_names_come_before_the_common_name() {
        let email = || SanType::Rfc822Name("alice@example.com".try_into().unwrap());
        let dns = || SanType::DnsName("laptop.example".try_into().unwrap());
        let address = || SanType::IpAddress([192, 0, 2, 1].into());
        let alice = || Some(DnValue::Utf8String("Alice Ä".into()));
        for (names, common_name, expected) in [
            (vec![email(), dns()], alice(), Some("alice@example.com")),
            (vec![address(), dns()], alice(), Some("laptop.example")),
            (vec![address()], alice(), Some("Alice Ä")),
            (vec![], alice(), Some("Alice Ä")),
            (vec![], Some(DnValue::Utf8String("a\0b".into())), None),
            (vec![], None, None),
        ] {
            let found = name(&certificate(names, common_name));
            assert_eq!(found.as_deref(), expected);
        }
    }

    #[test]
    fn damaged_certificates_do_no_harm() {
        let dns = SanType::DnsName("laptop.example".try_into().unwrap());
        let good = certificate(vec![dns], None);
        for length in 0..good.len() {
            assert_eq!(name(&good[..length]), None);
        }
        for position in 0..good.len() {
            for bits in [0x01, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[position] ^= bits;
                let _ = name(&bad);
            }
        }
    }
}
