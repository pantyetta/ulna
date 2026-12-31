//! `/v1/users`

mod model;

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use ulna_database::admin::UserChange;

use self::model::{Change, NewUser, User};
use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::{Body, Key, Page, Precondition, Secret, vlan},
    response::{self, reply},
};

const KIND: &str = "user";
/// What fits into a User-Name.
const MAX_NAME_LEN: usize = 253;

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/users", get(list)).route(
        "/v1/users/{name}",
        get(read).put(replace).patch(change).delete(remove),
    )
}

async fn list(State(app): State<Arc<App>>, page: Page) -> Result<Response, ApiError> {
    let entries = async |limit| {
        app.database
            .list_users(&page.search, &page.after, limit)
            .await
    };
    response::list(page.limit, entries, |u| u.name.clone(), User::from).await
}

async fn read(State(app): State<Arc<App>>, Key(name): Key) -> Result<Response, ApiError> {
    let entry = app.database.get_user(&name).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    Ok(reply(StatusCode::OK, &User::from(entry)))
}

async fn replace(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Precondition(if_present): Precondition,
    Body(new): Body<NewUser>,
) -> Result<Response, ApiError> {
    if name.len() > MAX_NAME_LEN {
        return Err(ApiError::InvalidValue("the name is longer than 253 octets"));
    }
    let vlan = vlan(new.vlan)?;
    let password = encrypt(&app, &name, &new.password)?;
    let database = &app.database;
    let result = database
        .put_user(&name, &password, vlan, if_present)
        .await?;
    response::put(&actor, KIND, &name, result, User::from)
}

async fn change(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
    Body(change): Body<Change>,
) -> Result<Response, ApiError> {
    let vlan = change.vlan.map(vlan).transpose()?;
    let password = change.password.map(|p| encrypt(&app, &name, &p));
    let password = password.transpose()?;
    let change = UserChange { password, vlan };
    let entry = app.database.change_user(&name, &change).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    actor.did("change", KIND, &name);
    Ok(reply(StatusCode::OK, &User::from(entry)))
}

async fn remove(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(name): Key,
) -> Result<StatusCode, ApiError> {
    let found = app.database.delete_user(&name).await?;
    response::deleted(&actor, KIND, &name, found)
}

fn encrypt(app: &App, name: &str, Secret(password): &Secret) -> Result<String, ApiError> {
    app.keys.encrypt_password(name, password).map_err(|error| {
        tracing::error!(error, "cannot encrypt a password");
        ApiError::Internal
    })
}
