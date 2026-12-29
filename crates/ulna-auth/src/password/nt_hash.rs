//! The password hash of Windows (RFC 2759 section 8.3): MD4, without a salt.

use md4::{Digest, Md4};
use zeroize::Zeroizing;

/// `None` if the password is not UTF-8.
pub(super) fn nt_password_hash(password: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let mut hasher = Md4::new();
    for unit in str::from_utf8(password).ok()?.encode_utf16() {
        hasher.update(unit.to_le_bytes());
    }
    Some(Zeroizing::new(hasher.finalize().into()))
}

/// Hashes a password for `Credential::nt_hash`. `None` if it is empty.
#[must_use]
pub fn nt_hash(password: &str) -> Option<String> {
    if password.is_empty() {
        return None;
    }
    let hash = nt_password_hash(password.as_bytes())?;
    Some(hash.iter().map(|octet| format!("{octet:02x}")).collect())
}
