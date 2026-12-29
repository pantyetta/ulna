//! Text that a peer sent.

/// As it is if that is readable, otherwise with escapes. Never empty of
/// information, and never with control characters.
#[must_use]
pub fn readable(octets: &[u8]) -> String {
    match std::str::from_utf8(octets) {
        Ok(text) if !text.chars().any(char::is_control) => text.to_owned(),
        _ => octets.escape_ascii().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::readable;

    #[test]
    fn only_the_unreadable_is_escaped() {
        assert_eq!(readable("山田".as_bytes()), "山田");
        assert_eq!(readable(b"a\0b"), "a\\x00b");
        assert_eq!(readable(b"\xff"), "\\xff");
    }
}
