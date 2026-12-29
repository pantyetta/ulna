//! MAC addresses, as switches write them.

/// Compares equal however it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Accepts twelve hexadecimal digits with any of `:`, `-` and `.` between
    /// them, since vendors group them differently.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        let mut address = 0_u64;
        let mut digits = 0;
        for (i, c) in text.iter().enumerate() {
            match char::from(*c).to_digit(16) {
                Some(digit) => {
                    digits += 1;
                    if digits > 12 {
                        return None;
                    }
                    address = address << 4 | u64::from(digit);
                }
                None if i > 0 && i + 1 < text.len() && b":-.".contains(c) => {}
                None => return None,
            }
        }
        let [_, _, octets @ ..] = address.to_be_bytes();
        (digits == 12).then_some(Self(octets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notations_are_the_same_address() {
        let expected = Some(MacAddress([0, 0x11, 0x22, 0xaa, 0xbb, 0xcc]));
        for text in [
            "00:11:22:aa:bb:cc",
            "00-11-22-AA-BB-CC",
            "0011.22aa.bbcc",
            "001122aabbcc",
            "001122-AABBCC",
        ] {
            assert_eq!(MacAddress::parse(text.as_bytes()), expected, "{text}");
        }
        for text in [
            "",
            "alice",
            "001122aabbc",
            "001122aabbccd",
            "001122aabbcg",
            ":001122aabbcc",
            "001122aabbcc:",
            "00 11 22 aa bb cc",
        ] {
            assert_eq!(MacAddress::parse(text.as_bytes()), None, "{text}");
        }
    }
}
