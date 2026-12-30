//! The cookie that shows who has logged in.

use axum::http::{HeaderMap, HeaderValue, header};

pub struct LoginCookie {
    secure: bool,
}

impl LoginCookie {
    /// Without TLS, browsers would not send a secure cookie back.
    pub const fn new(secure: bool) -> Self {
        Self { secure }
    }

    /// With the prefix, browsers let nobody else set it, such as another
    /// service under the same domain.
    const fn name(&self) -> &'static str {
        if self.secure {
            "__Host-ulna-admin"
        } else {
            "ulna-admin"
        }
    }

    pub fn find<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find_map(|(name, value)| (name == self.name()).then_some(value))
    }

    /// Until the browser closes; the server ends it earlier.
    pub fn set(&self, token: &str) -> Option<HeaderValue> {
        self.header(token, "")
    }

    pub fn clear(&self) -> Option<HeaderValue> {
        self.header("", "; Max-Age=0")
    }

    fn header(&self, value: &str, more: &str) -> Option<HeaderValue> {
        let secure = if self.secure { "; Secure" } else { "" };
        let name = self.name();
        let text = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict{secure}{more}");
        let mut header = HeaderValue::try_from(text).ok()?;
        header.set_sensitive(true);
        Some(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_its_own() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "a=1; ulna-admin=plain".parse().unwrap());
        assert_eq!(LoginCookie::new(true).find(&headers), None);
        assert_eq!(LoginCookie::new(false).find(&headers), Some("plain"));
        let more = "x; __Host-ulna-admin=abc_-; b=2".parse().unwrap();
        headers.append(header::COOKIE, more);
        assert_eq!(LoginCookie::new(true).find(&headers), Some("abc_-"));
    }

    #[test]
    fn scripts_and_other_sites_do_not_get_it() {
        let header = LoginCookie::new(true).set("t").unwrap();
        assert_eq!(
            header.to_str().unwrap(),
            "__Host-ulna-admin=t; Path=/; HttpOnly; SameSite=Strict; Secure"
        );
    }
}
