//! Vendor-Specific attributes in the recommended format (RFC 2865 section
//! 5.26).

use crate::{AttributeType, Attributes, MAX_VALUE_LEN};

/// The enterprise number of Microsoft.
pub const MICROSOFT: u32 = 311;

/// Vendor-Id, Vendor-Type and Vendor-Length.
const OVERHEAD: usize = 6;

impl<'a> Attributes<'a> {
    /// Values of a vendor's attributes. One Vendor-Specific may hold several;
    /// anything after a malformed one is ignored, as vendors are free to use
    /// other formats.
    pub fn vendor(&self, vendor: u32, wanted: u8) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        self.all(AttributeType::VENDOR_SPECIFIC)
            .filter_map(move |value| {
                let (id, rest) = value.split_first_chunk()?;
                (u32::from_be_bytes(*id) == vendor).then_some(rest)
            })
            .flat_map(|mut rest| {
                std::iter::from_fn(move || {
                    let (&[kind, len], _) = rest.split_first_chunk()?;
                    let (attribute, tail) = rest.split_at_checked(usize::from(len))?;
                    rest = tail;
                    Some((kind, attribute.get(2..)?))
                })
            })
            .filter(move |(kind, _)| *kind == wanted)
            .map(|(_, value)| value)
    }
}

/// The value of a Vendor-Specific that holds one attribute.
#[must_use]
pub fn vendor_value(vendor: u32, kind: u8, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() + OVERHEAD <= MAX_VALUE_LEN);
    let mut value = vendor.to_be_bytes().to_vec();
    value.extend([kind, (data.len() + 2) as u8]);
    value.extend(data);
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, RequestBuilder};

    #[test]
    fn finds_attributes_however_they_are_grouped() {
        let mut b = RequestBuilder::new(1, [0; 16]);
        for value in [
            &[0, 0, 1, 55, 11, 3, 7, 25, 4, 8, 9][..],
            &[0, 0, 0, 9, 25, 3, 1],         // another vendor
            &[0, 0, 1, 55],                  // nothing inside
            &[0, 0, 1],                      // no vendor
            &[0, 0, 1, 55, 25, 1, 25, 3, 1], // no room for its own header
            &[0, 0, 1, 55, 25, 9, 1],        // longer than the attribute
            &vendor_value(MICROSOFT, 25, &[5]),
        ] {
            b.attribute(AttributeType::VENDOR_SPECIFIC, value).unwrap();
        }
        let datagram = b.finish(b"secret");
        let packet = Packet::parse(&datagram).unwrap();
        let attributes = packet.attributes().unwrap();
        let found = |kind| attributes.vendor(MICROSOFT, kind).collect::<Vec<_>>();
        assert_eq!(found(25), [&[8, 9][..], &[5]]);
        assert_eq!(found(11), [&[7][..]]);
        assert!(found(1).is_empty());
    }
}
