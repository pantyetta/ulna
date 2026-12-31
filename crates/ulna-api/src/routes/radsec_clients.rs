//! `/v1/radsec-clients`: each NAS or proxy that comes over TLS

mod model;

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use ulna_database::{
    RadSecClientRow,
    admin::{AdminError, RadSecClientChange},
};

use self::model::{Change, Client, NewClient};
use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::{Body, Key, Page, Precondition, client_name, network},
    response::{self, reply},
};

const KIND: &str = "radsec_client";

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/radsec-clients", get(list)).route(
        "/v1/radsec-clients/{name}",
        get(read).put(replace).patch(change).delete(remove),
    )
}

async fn list(State(app): State<Arc<App>>, page: Page) -> Result<Response, ApiError> {
    let entries = async |limit| {
        app.database
            .list_radsec_clients(&page.search, &page.after, limit)
            .await
    };
    response::list(page.limit, entries, |c| c.name.clone(), Client::from).await
}

async fn read(State(app): State<Arc<App>>, Key(name): Key) -> Result<Response, ApiError> {
    let row = app.database.get_radsec_client(&name).await?;
    let row = row.ok_or(ApiError::NotFound)?;
    Ok(reply(StatusCode::OK, &Client::from(row)))
}

async fn replace(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Precondition(if_present): Precondition,
    Body(new): Body<NewClient>,
) -> Result<Response, ApiError> {
    client_name(&name)?;
    let row = RadSecClientRow {
        name: name.clone(),
        certificate_name: new.certificate_name.to_ascii_lowercase(),
        address: new.address.as_deref().map(network).transpose()?,
        mac_authentication: new.mac_authentication,
        status_server: new.status_server,
    };
    let result = app.database.put_radsec_client(&row, if_present).await;
    response::put(&actor, KIND, &name, result.map_err(explain)?, Client::from)
}

async fn change(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Body(change): Body<Change>,
) -> Result<Response, ApiError> {
    let address = (change.address)
        .map(|address| address.as_deref().map(network).transpose())
        .transpose()?;
    let change = RadSecClientChange {
        certificate_name: change.certificate_name.map(|n| n.to_ascii_lowercase()),
        address,
        mac_authentication: change.mac_authentication,
        status_server: change.status_server,
    };
    let row = app.database.change_radsec_client(&name, &change).await;
    let row = row.map_err(explain)?.ok_or(ApiError::NotFound)?;
    actor.did("change", KIND, &name);
    Ok(reply(StatusCode::OK, &Client::from(row)))
}

async fn remove(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
) -> Result<StatusCode, ApiError> {
    let found = app.database.delete_radsec_client(&name).await?;
    response::deleted(&actor, KIND, &name, found)
}

/// Everything else was checked before.
fn explain(error: AdminError) -> ApiError {
    match error {
        AdminError::Refused => {
            ApiError::InvalidValue("certificate_name must be a DNS name, or `*.` and one")
        }
        other => other.into(),
    }
}
