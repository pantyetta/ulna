//! `/v1/clients`: each NAS or proxy that may ask ulna

mod model;

use std::{net::IpAddr, sync::Arc};

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use ipnet::IpNet;
use ulna_database::admin::{ClientChange, ClientEntry};

use self::model::{Change, Client, NewClient};
use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::{Body, Key, Page, Precondition, Secret},
    response::{self, reply},
};

const KIND: &str = "client";
/// ulna counts packets from unknown addresses under this name.
const RESERVED_NAME: &str = "unknown";

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/clients", get(list)).route(
        "/v1/clients/{name}",
        get(read).put(replace).patch(change).delete(remove),
    )
}

async fn list(State(app): State<Arc<App>>, page: Page) -> Result<Response, ApiError> {
    let entries = async |limit| app.database.list_clients(&page.after, limit).await;
    response::list(page.limit, entries, |c| c.name.clone(), Client::from).await
}

async fn read(State(app): State<Arc<App>>, Key(name): Key) -> Result<Response, ApiError> {
    let entry = app.database.get_client(&name).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    Ok(reply(StatusCode::OK, &Client::from(entry)))
}

async fn replace(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Precondition(if_present): Precondition,
    Body(new): Body<NewClient>,
) -> Result<Response, ApiError> {
    if name == RESERVED_NAME {
        return Err(ApiError::InvalidValue("this name is reserved"));
    }
    let secret = encrypt(&app, &name, &new.secret)?;
    let entry = ClientEntry {
        name: name.clone(),
        address: network(&new.address)?,
        require_message_authenticator: new.require_message_authenticator,
        mac_authentication: new.mac_authentication,
        status_server: new.status_server,
    };
    let result = app.database.put_client(&entry, &secret, if_present).await?;
    response::put(&actor, KIND, &name, result, Client::from)
}

async fn change(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Body(change): Body<Change>,
) -> Result<Response, ApiError> {
    let secret = change
        .secret
        .map(|s| encrypt(&app, &name, &s))
        .transpose()?;
    let change = ClientChange {
        address: change.address.as_deref().map(network).transpose()?,
        secret,
        require_message_authenticator: change.require_message_authenticator,
        mac_authentication: change.mac_authentication,
        status_server: change.status_server,
    };
    let entry = app.database.change_client(&name, &change).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    actor.did("change", KIND, &name);
    Ok(reply(StatusCode::OK, &Client::from(entry)))
}

async fn remove(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
) -> Result<StatusCode, ApiError> {
    let found = app.database.delete_client(&name).await?;
    response::deleted(&actor, KIND, &name, found)
}

fn network(text: &str) -> Result<String, ApiError> {
    let network = text
        .parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from));
    match network {
        Ok(network) if network == network.trunc() => Ok(network.to_string()),
        Ok(_) => Err(ApiError::InvalidValue("the address has host bits set")),
        Err(_) => Err(ApiError::InvalidValue(
            "address must be an IP address or a network",
        )),
    }
}

fn encrypt(app: &App, name: &str, Secret(secret): &Secret) -> Result<String, ApiError> {
    app.keys.encrypt(name, secret.as_bytes()).map_err(|error| {
        tracing::error!(error, "cannot encrypt a shared secret");
        ApiError::Internal
    })
}
