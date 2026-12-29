//! Attribute-value pairs, in the format of Diameter (RFC 5281 section 10).

const VENDOR: u8 = 0x80;
const MANDATORY: u8 = 0x40;
/// Code, Flags and Length.
const HEADER: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Avp<'a> {
    pub code: u32,
    /// Zero for the attributes of RADIUS and Diameter themselves.
    pub vendor: u32,
    pub mandatory: bool,
    pub data: &'a [u8],
}

/// `None` if any AVP is malformed.
pub(super) fn parse(mut bytes: &[u8]) -> Option<Vec<Avp<'_>>> {
    let mut avps = Vec::new();
    while !bytes.is_empty() {
        let (header, _) = bytes.split_first_chunk::<HEADER>()?;
        let [c0, c1, c2, c3, flags, l0, l1, l2] = *header;
        let length = u32::from_be_bytes([0, l0, l1, l2]) as usize;
        let mut data = bytes.get(HEADER..length)?;
        let mut vendor = 0;
        if flags & VENDOR != 0 {
            let (id, rest) = data.split_first_chunk::<4>()?;
            vendor = u32::from_be_bytes(*id);
            data = rest;
        }
        avps.push(Avp {
            code: u32::from_be_bytes([c0, c1, c2, c3]),
            vendor,
            mandatory: flags & MANDATORY != 0,
            data,
        });
        // Some peers leave out the padding after the last AVP.
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(avps)
}

/// Encodes one AVP without the M bit, which RFC 5281 section 11.4 requires to
/// be possible.
pub(super) fn encode(code: u32, vendor: u32, data: &[u8]) -> Vec<u8> {
    let vendor_id = if vendor == 0 { 0 } else { 4 };
    let length = HEADER + vendor_id + data.len();
    let mut avp = Vec::with_capacity(length.next_multiple_of(4));
    avp.extend_from_slice(&code.to_be_bytes());
    // The high octet is Flags: messages are far below 16 MiB.
    let [_, l0, l1, l2] = (length as u32).to_be_bytes();
    avp.extend_from_slice(&[if vendor == 0 { 0 } else { VENDOR }, l0, l1, l2]);
    if vendor != 0 {
        avp.extend_from_slice(&vendor.to_be_bytes());
    }
    avp.extend_from_slice(data);
    avp.resize(length.next_multiple_of(4), 0);
    avp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_padding_vendors_and_flags() {
        let mut bytes = encode(1, 0, b"alice");
        assert_eq!(bytes.len(), 16);
        bytes.extend([0, 0, 0, 25, 0xc0, 0, 0, 13, 0, 0, 1, 55, 9]);
        let avps = parse(&bytes).unwrap();
        let [user, vendor] = avps[..] else { panic!() };
        assert_eq!((user.code, user.vendor, user.mandatory), (1, 0, false));
        assert_eq!(user.data, b"alice");
        assert_eq!(
            (vendor.code, vendor.vendor, vendor.mandatory),
            (25, 311, true)
        );
        assert_eq!(vendor.data, [9]);
        assert_eq!(parse(&encode(26, 311, b"ok")).unwrap()[0].vendor, 311);
    }

    #[test]
    fn refuses_impossible_lengths() {
        for bad in [
            &[0, 0, 0, 1, 0, 0, 0][..],
            &[0, 0, 0, 1, 0, 0, 0, 0],
            &[0, 0, 0, 1, 0, 0, 0, 7],
            &[0, 0, 0, 1, 0, 0, 0, 9],
            &[0, 0, 0, 1, 0x80, 0, 0, 11, 0, 0, 0],
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
