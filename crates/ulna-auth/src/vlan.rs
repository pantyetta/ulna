//! Putting someone into a VLAN (design 0013).

use std::fmt;

use ulna_proto::AttributeType;

use crate::ReplyAttributes;

/// RFC 2868 section 3.1; the value for VLANs is from RFC 3580.
const TUNNEL_TYPE_VLAN: u8 = 13;
/// RFC 2868 section 3.2: all 802 media.
const TUNNEL_MEDIUM_802: u8 = 6;
/// RFC 3580 section 3.31: zero where there is only one tunnel.
const NO_TAG: u8 = 0;

/// From 1 to 4094.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanId(u16);

impl VlanId {
    #[must_use]
    pub fn new(number: i64) -> Option<Self> {
        let number = u16::try_from(number).ok()?;
        (1..=4094).contains(&number).then_some(Self(number))
    }

    #[must_use]
    pub fn number(self) -> u16 {
        self.0
    }

    /// For an Access-Accept.
    #[must_use]
    pub fn attributes(self) -> ReplyAttributes {
        let group = [&[NO_TAG], self.to_string().as_bytes()].concat();
        vec![
            (
                AttributeType::TUNNEL_TYPE,
                vec![NO_TAG, 0, 0, TUNNEL_TYPE_VLAN],
            ),
            (
                AttributeType::TUNNEL_MEDIUM_TYPE,
                vec![NO_TAG, 0, 0, TUNNEL_MEDIUM_802],
            ),
            (AttributeType::TUNNEL_PRIVATE_GROUP_ID, group),
        ]
    }
}

impl fmt::Display for VlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_numbers_that_exist() {
        for number in [1, 4094] {
            assert_eq!(VlanId::new(number).unwrap().to_string(), number.to_string());
        }
        for number in [-1, 0, 4095, 65537] {
            assert!(VlanId::new(number).is_none(), "{number}");
        }
    }

    #[test]
    fn attributes_as_rfc_3580_describes() {
        let expected = [
            (AttributeType(64), vec![0, 0, 0, 13]),
            (AttributeType(65), vec![0, 0, 0, 6]),
            (AttributeType(81), b"\x00100".to_vec()),
        ];
        assert_eq!(VlanId::new(100).unwrap().attributes(), expected);
    }
}
