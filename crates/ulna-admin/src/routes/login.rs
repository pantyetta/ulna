//! Logging in and out, and changing one's own password.

use std::{net::Ipv6Addr, sync::Arc};

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{AppendHeaders, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use super::recorded::recorded;
use crate::{
    actor::{Actor, Address},
    app::App,
    error::{ApiError, reply},
    password::is_long_enough,
    request::Body,
    store::Subject,
};

pub fn public_routes() -> Router<Arc<App>> {
    Router::new().route("/api/login", post(log_in))
}

pub fn protected_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/logout", post(log_out))
        .route("/api/me", get(me))
        .route("/api/password", post(change_password))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    name: String,
    password: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPassword {
    current: Zeroizing<String>,
    new: Zeroizing<String>,
}

fn subject(action: &'static str, name: &str) -> Subject {
    Subject {
        action,
        kind: "login",
        name: name.to_owned(),
        fields: Vec::new(),
    }
}

/// Where attempts are counted together. Everyone with IPv6 has at least a /64
/// of addresses to try from.
fn network(address: &str) -> String {
    match address.parse::<Ipv6Addr>() {
        Ok(v6) => {
            let network = Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX));
            format!("{network}/64")
        }
        Err(_) => address.to_owned(),
    }
}

fn new_token() -> Result<Zeroizing<String>, ApiError> {
    let mut random = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *random).map_err(|_| ApiError::Internal)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(*random)))
}

async fn log_in(
    State(app): State<Arc<App>>,
    Address(address): Address,
    Body(Credentials { name, password }): Body<Credentials>,
) -> Result<Response, ApiError> {
    if name.contains('\0') {
        return Err(ApiError::WrongLogin);
    }
    if !app.store.may_try(&name, &network(&address)).await? {
        tracing::warn!(address, "refused a login: too many attempts");
        app.logins.attempt("too_many");
        return Err(ApiError::TooManyLogins);
    }
    let administrator = app.store.administrator(&name).await?;
    let hash = administrator.as_ref().map(|a| a.password_hash.clone());
    let right = app.passwords.matches(password, hash).await?;
    let Some(administrator) = administrator.filter(|_| right) else {
        // Not the name: people type their password there by mistake.
        tracing::warn!(address, "refused a login: wrong name or password");
        app.logins.attempt("wrong");
        return Err(ApiError::WrongLogin);
    };

    let token = new_token()?;
    let cookie = app.cookie.set(&token).ok_or(ApiError::Internal)?;
    let actor = Actor {
        administrator: name.clone(),
        address: address.clone(),
    };
    let work = {
        let (app, name) = (Arc::clone(&app), name.clone());
        async move {
            let network = network(&address);
            let done = app.store.log_in(&administrator, &name, &network, &token);
            if done.await? {
                Ok(())
            } else {
                Err(ApiError::WrongLogin)
            }
        }
    };
    recorded(Arc::clone(&app), actor, subject("log_in", &name), work).await?;
    app.logins.attempt("accepted");
    let cookie = AppendHeaders([(header::SET_COOKIE, cookie)]);
    Ok((cookie, reply(StatusCode::OK, &json!({ "name": name }))).into_response())
}

async fn log_out(
    State(app): State<Arc<App>>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = app.cookie.find(&headers).unwrap_or_default().to_owned();
    let cookie = app.cookie.clear().ok_or(ApiError::Internal)?;
    let subject = subject("log_out", &actor.administrator);
    let work = {
        let app = Arc::clone(&app);
        async move { Ok(app.store.log_out(&token).await?) }
    };
    recorded(app, actor, subject, work).await?;
    let cookie = AppendHeaders([(header::SET_COOKIE, cookie)]);
    Ok((StatusCode::NO_CONTENT, cookie).into_response())
}

/// Asks for the current password, because whoever sits at an open browser is
/// not always who logged in. Attempts count together with those to log in.
async fn change_password(
    State(app): State<Arc<App>>,
    actor: Actor,
    Body(NewPassword { current, new }): Body<NewPassword>,
) -> Result<Response, ApiError> {
    if !is_long_enough(&new) {
        return Err(ApiError::InvalidValue("the new password is too short"));
    }
    let name = actor.administrator.clone();
    let network = network(&actor.address);
    if !app.store.may_try(&name, &network).await? {
        tracing::warn!(actor.address, "refused a new password: too many attempts");
        return Err(ApiError::TooManyLogins);
    }
    let administrator = app.store.administrator(&name).await?;
    let administrator = administrator.ok_or(ApiError::Unauthorized)?;
    let hash = Some(administrator.password_hash.clone());
    if !app.passwords.matches(current, hash).await? {
        tracing::warn!(actor.address, "refused a new password: wrong current one");
        return Err(ApiError::WrongPassword);
    }
    let hash = app.passwords.hash(new).await?;

    let token = new_token()?;
    let cookie = app.cookie.set(&token).ok_or(ApiError::Internal)?;
    let subject = Subject {
        action: "change",
        kind: "administrator",
        name: name.clone(),
        fields: vec!["password".into()],
    };
    let work = {
        let app = Arc::clone(&app);
        async move {
            let store = &app.store;
            let done = store.change_password(&administrator, &hash, &name, &network, &token);
            if done.await? {
                Ok(())
            } else {
                Err(ApiError::WrongPassword)
            }
        }
    };
    recorded(app, actor, subject, work).await?;
    let cookie = AppendHeaders([(header::SET_COOKIE, cookie)]);
    Ok((StatusCode::NO_CONTENT, cookie).into_response())
}

async fn me(actor: Actor) -> Response {
    reply(StatusCode::OK, &json!({ "name": actor.administrator }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_are_counted_by_network() {
        assert_eq!(network("192.0.2.7"), "192.0.2.7");
        assert_eq!(network("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
        assert_eq!(network("unknown"), "unknown");
    }
}
