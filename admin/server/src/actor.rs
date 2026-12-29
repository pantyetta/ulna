//! Who is behind a request.

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, HeaderName, StatusCode, request::Parts},
};

use crate::app::App;

/// The other end of the connection.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// Where the browser is: the peer, or what the proxy in front says.
pub struct Address(pub String);

impl FromRequestParts<Arc<App>> for Address {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Infallible> {
        let peer = parts.extensions.get::<ConnectInfo<Peer>>();
        let peer = peer.map(|ConnectInfo(Peer(address))| address.ip().to_canonical());
        let address = forwarded(&parts.headers, app.address_header.as_ref()).or(peer);
        Ok(Self(address.map_or("unknown".into(), |a| a.to_string())))
    }
}

/// The last one: those before it came from the browser, which may lie.
fn forwarded(headers: &HeaderMap, name: Option<&HeaderName>) -> Option<IpAddr> {
    let last = headers.get_all(name?).iter().next_back()?.to_str().ok()?;
    let last = last.rsplit(',').next()?.trim();
    last.parse().ok()
}

/// An administrator who has logged in; put there by the middleware.
#[derive(Debug, Clone)]
pub struct Actor {
    pub administrator: String,
    pub address: String,
}

impl<S: Sync> FromRequestParts<S> for Actor {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, StatusCode> {
        // Only a route that forgot the middleware ends here: let nobody in.
        let actor = parts.extensions.get::<Self>().cloned();
        actor.ok_or(StatusCode::UNAUTHORIZED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_proxy_is_believed() {
        let name = HeaderName::from_static("x-forwarded-for");
        let mut headers = HeaderMap::new();
        assert_eq!(forwarded(&headers, Some(&name)), None);
        headers.append(&name, "10.0.0.1, 192.0.2.7".parse().unwrap());
        assert_eq!(forwarded(&headers, Some(&name)), "192.0.2.7".parse().ok());
        assert_eq!(forwarded(&headers, None), None);
        headers.append(&name, "2001:db8::1".parse().unwrap());
        assert_eq!(forwarded(&headers, Some(&name)), "2001:db8::1".parse().ok());
        headers.append(&name, "nonsense".parse().unwrap());
        assert_eq!(forwarded(&headers, Some(&name)), None);
    }
}
