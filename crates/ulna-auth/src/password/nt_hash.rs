//! The password hash of Windows (RFC 2759 section 8.3): MD4, without a salt.

use md4::{Digest, Md4};
use zeroize::Zeroizing;

pub(super) fn nt_password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut hasher = Md4::new();
    for unit in password.encode_utf16() {
        hasher.update(unit.to_le_bytes());
    }
    Zeroizing::new(hasher.finalize().into())
}
