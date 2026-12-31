//! `/v1/devices`, for MAC authentication

use std::sync::Arc;

use axum::{Router, extract::State, http::StatusCode, response::Response, routing::get};
use serde::{Deserialize, Serialize};
use ulna_auth::MacAddress;
use ulna_database::admin::DeviceEntry;

use crate::{
    actor::Actor,
    app::App,
    error::ApiError,
    request::{Body, Key, Page, Precondition, vlan},
    response::{self, reply},
};

const KIND: &str = "device";

#[derive(Serialize)]
struct Device {
    mac: String,
    vlan: Option<i32>,
}

impl From<DeviceEntry> for Device {
    fn from(entry: DeviceEntry) -> Self {
        Self {
            mac: entry.mac,
            vlan: entry.vlan,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDevice {
    vlan: Option<i64>,
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/devices", get(list))
        .route("/v1/devices/{mac}", get(read).put(replace).delete(remove))
}

/// Any notation will do.
fn parse(mac: &str) -> Result<MacAddress, ApiError> {
    MacAddress::parse(mac.as_bytes()).ok_or(ApiError::InvalidValue("this is not a MAC address"))
}

/// A part of one, in any notation too.
fn digits(part: &str) -> String {
    let digits = part.chars().filter(|c| !":-. ".contains(*c));
    digits.collect::<String>().to_ascii_lowercase()
}

async fn list(State(app): State<Arc<App>>, page: Page) -> Result<Response, ApiError> {
    let search = digits(&page.search);
    let entries = async |limit| app.database.list_devices(&search, &page.after, limit).await;
    response::list(page.limit, entries, |d| d.mac.clone(), Device::from).await
}

async fn read(State(app): State<Arc<App>>, Key(mac): Key) -> Result<Response, ApiError> {
    let entry = app.database.get_device(parse(&mac)?).await?;
    let entry = entry.ok_or(ApiError::NotFound)?;
    Ok(reply(StatusCode::OK, &Device::from(entry)))
}

async fn replace(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(mac): Key,
    Precondition(if_present): Precondition,
    Body(new): Body<NewDevice>,
) -> Result<Response, ApiError> {
    let mac = parse(&mac)?;
    let vlan = vlan(new.vlan)?;
    let result = app.database.put_device(mac, vlan, if_present).await?;
    response::put(&actor, KIND, &mac.to_string(), result, Device::from)
}

async fn remove(
    State(app): State<Arc<App>>,
    actor: Actor,
    Key(mac): Key,
) -> Result<StatusCode, ApiError> {
    let mac = parse(&mac)?;
    let found = app.database.delete_device(mac).await?;
    response::deleted(&actor, KIND, &mac.to_string(), found)
}
