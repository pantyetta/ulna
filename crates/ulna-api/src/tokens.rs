//! Who may use the API.

use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const PREFIX: &str = "ulna_";
const HASH_LEN: usize = 32;

/// Makes a token and its hash. The token is random and long, so nobody can
/// find it from the hash, however fast that is to compute.
pub fn generate() -> Result<(Zeroizing<String>, String), String> {
    let mut random = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *random).map_err(|e| format!("no random numbers: {e}"))?;
    let token = Zeroizing::new(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(*random)));
    let hash = hash(token.as_bytes());
    let hex = hash.iter().map(|octet| format!("{octet:02x}")).collect();
    Ok((token, hex))
}

fn hash(token: &[u8]) -> Vec<u8> {
    digest(&SHA256, token).as_ref().to_vec()
}

#[derive(Debug, Default)]
pub struct Tokens(Vec<(Arc<str>, Vec<u8>)>);

impl Tokens {
    /// The hash is in hexadecimal.
    pub fn insert(&mut self, name: &str, hash: &str) -> Result<(), &'static str> {
        if name.is_empty() {
            return Err("the name is empty");
        }
        if self.0.iter().any(|(n, _)| **n == *name) {
            return Err("the name is used twice");
        }
        const PROBLEM: &str = "sha256 must be 64 hexadecimal digits, from `ulna-api new-token`";
        let (pairs, []) = hash.as_bytes().as_chunks::<2>() else {
            return Err(PROBLEM);
        };
        let digit = |c: u8| char::from(c).to_digit(16);
        let octet = |[high, low]: &[u8; 2]| Some((digit(*high)? * 16 + digit(*low)?) as u8);
        let hash: Vec<u8> = pairs
            .iter()
            .map(octet)
            .collect::<Option<_>>()
            .ok_or(PROBLEM)?;
        if hash.len() != HASH_LEN {
            return Err(PROBLEM);
        }
        self.0.push((name.into(), hash));
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The name of a token.
    pub fn find(&self, token: &[u8]) -> Option<Arc<str>> {
        let hash = hash(token);
        let (name, _) = self.0.iter().find(|(_, h)| h.ct_eq(&hash).into())?;
        Some(Arc::clone(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_generated_tokens_are_known() {
        let (token, hash) = generate().unwrap();
        let mut tokens = Tokens::default();
        tokens.insert("ui", &hash).unwrap();
        assert_eq!(tokens.find(token.as_bytes()).as_deref(), Some("ui"));
        for wrong in [
            "",
            "ulna_",
            &hash,
            &token[1..],
            generate().unwrap().0.as_str(),
        ] {
            assert!(tokens.find(wrong.as_bytes()).is_none());
        }
        assert!(tokens.insert("ui", &hash).is_err());
        assert!(tokens.insert("", &hash).is_err());
        for bad in ["", "abc", "zz", &hash[2..], token.as_str()] {
            assert!(tokens.insert("other", bad).is_err(), "{bad}");
        }
    }
}
