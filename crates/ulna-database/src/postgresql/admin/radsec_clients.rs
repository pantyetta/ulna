//! The statements for `ulna_radsec_clients`.

use super::{
    super::{PostgreSql, clients::radsec_client, span},
    created,
};
use crate::{
    RadSecClientRow,
    admin::{IfPresent, Put, RadSecClientChange},
};

const LIST: &str = concat!(
    "SELECT ",
    radsec_client!(),
    " FROM ulna_radsec_clients WHERE name > $1 \
     AND strpos(lower(concat_ws(' ', name, certificate_name, address)), lower($3)) > 0 ORDER BY name LIMIT $2"
);

const GET: &str = concat!(
    "SELECT ",
    radsec_client!(),
    " FROM ulna_radsec_clients WHERE name = $1"
);

const CREATE: &str = concat!(
    "INSERT INTO ulna_radsec_clients (name, certificate_name, address, mac_authentication, \
     status_server) VALUES ($1, $2, $3::text::cidr, $4, $5) \
     ON CONFLICT (name) DO NOTHING RETURNING ",
    radsec_client!(),
    created!()
);

const PUT: &str = concat!(
    "INSERT INTO ulna_radsec_clients (name, certificate_name, address, mac_authentication, \
     status_server) VALUES ($1, $2, $3::text::cidr, $4, $5) \
     ON CONFLICT (name) DO UPDATE SET certificate_name = excluded.certificate_name, \
     address = excluded.address, mac_authentication = excluded.mac_authentication, \
     status_server = excluded.status_server RETURNING ",
    radsec_client!(),
    created!()
);

const CHANGE: &str = concat!(
    "UPDATE ulna_radsec_clients SET certificate_name = coalesce($2, certificate_name), \
     address = CASE WHEN $3 THEN $4::text::cidr ELSE address END, \
     mac_authentication = coalesce($5, mac_authentication), \
     status_server = coalesce($6, status_server) WHERE name = $1 RETURNING ",
    radsec_client!()
);

const DELETE: &str = "DELETE FROM ulna_radsec_clients WHERE name = $1";

const TABLE: &str = "ulna_radsec_clients";

impl PostgreSql {
    pub async fn list_radsec_clients(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<RadSecClientRow>, sqlx::Error> {
        self.list(span("SELECT", TABLE), LIST, search, after, limit)
            .await
    }

    pub async fn get_radsec_client(
        &self,
        name: &str,
    ) -> Result<Option<RadSecClientRow>, sqlx::Error> {
        self.one(
            span("SELECT", TABLE),
            sqlx::query(GET).bind(name.to_owned()),
        )
        .await
    }

    pub async fn put_radsec_client(
        &self,
        client: &RadSecClientRow,
        if_present: IfPresent,
    ) -> Result<Put<RadSecClientRow>, sqlx::Error> {
        let statement = sqlx::query(match if_present {
            IfPresent::Replace => PUT,
            IfPresent::Keep => CREATE,
        })
        .bind(client.name.clone())
        .bind(client.certificate_name.clone())
        .bind(client.address.clone())
        .bind(client.mac_authentication)
        .bind(client.status_server);
        self.put(span("INSERT", TABLE), statement).await
    }

    pub async fn change_radsec_client(
        &self,
        name: &str,
        change: &RadSecClientChange,
    ) -> Result<Option<RadSecClientRow>, sqlx::Error> {
        let statement = sqlx::query(CHANGE)
            .bind(name.to_owned())
            .bind(change.certificate_name.clone())
            .bind(change.address.is_some())
            .bind(change.address.clone().flatten())
            .bind(change.mac_authentication)
            .bind(change.status_server);
        self.one(span("UPDATE", TABLE), statement).await
    }

    pub async fn delete_radsec_client(&self, name: &str) -> Result<bool, sqlx::Error> {
        self.delete(span("DELETE", TABLE), DELETE, name).await
    }
}
