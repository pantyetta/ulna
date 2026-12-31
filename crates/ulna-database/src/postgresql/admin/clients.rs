//! The statements for `ulna_clients`.

use sqlx::{FromRow, Row, postgres::PgRow};

use super::{
    super::{PostgreSql, span},
    created,
};
use crate::admin::{ClientChange, ClientEntry, IfPresent, Put};

/// Never the shared secrets.
macro_rules! client {
    () => {
        "name, address::text AS address, require_message_authenticator, mac_authentication, \
         status_server"
    };
}

const LIST_CLIENTS: &str = concat!(
    "SELECT ",
    client!(),
    " FROM ulna_clients WHERE name > $1 \
     AND strpos(lower(concat_ws(' ', name, address)), lower($3)) > 0 ORDER BY name LIMIT $2"
);

const GET_CLIENT: &str = concat!("SELECT ", client!(), " FROM ulna_clients WHERE name = $1");

const CREATE_CLIENT: &str = concat!(
    "INSERT INTO ulna_clients (name, address, secret, require_message_authenticator, \
     mac_authentication, status_server) VALUES ($1, $2::text::cidr, $3, $4, $5, $6) \
     ON CONFLICT (name) DO NOTHING RETURNING ",
    client!(),
    created!()
);

const PUT_CLIENT: &str = concat!(
    "INSERT INTO ulna_clients (name, address, secret, require_message_authenticator, \
     mac_authentication, status_server) VALUES ($1, $2::text::cidr, $3, $4, $5, $6) \
     ON CONFLICT (name) DO UPDATE SET address = excluded.address, secret = excluded.secret, \
     require_message_authenticator = excluded.require_message_authenticator, \
     mac_authentication = excluded.mac_authentication, \
     status_server = excluded.status_server RETURNING ",
    client!(),
    created!()
);

const CHANGE_CLIENT: &str = concat!(
    "UPDATE ulna_clients SET address = coalesce($2::text::cidr, address), \
     secret = coalesce($3, secret), \
     require_message_authenticator = coalesce($4, require_message_authenticator), \
     mac_authentication = coalesce($5, mac_authentication), \
     status_server = coalesce($6, status_server) WHERE name = $1 RETURNING ",
    client!()
);

const DELETE_CLIENT: &str = "DELETE FROM ulna_clients WHERE name = $1";

impl FromRow<'_, PgRow> for ClientEntry {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            address: row.try_get("address")?,
            require_message_authenticator: row.try_get("require_message_authenticator")?,
            mac_authentication: row.try_get("mac_authentication")?,
            status_server: row.try_get("status_server")?,
        })
    }
}

impl PostgreSql {
    pub async fn list_clients(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<ClientEntry>, sqlx::Error> {
        self.list(
            span("SELECT", "ulna_clients"),
            LIST_CLIENTS,
            search,
            after,
            limit,
        )
        .await
    }

    pub async fn get_client(&self, name: &str) -> Result<Option<ClientEntry>, sqlx::Error> {
        self.one(
            span("SELECT", "ulna_clients"),
            sqlx::query(GET_CLIENT).bind(name.to_owned()),
        )
        .await
    }

    pub async fn put_client(
        &self,
        client: &ClientEntry,
        secret: &str,
        if_present: IfPresent,
    ) -> Result<Put<ClientEntry>, sqlx::Error> {
        let statement = sqlx::query(match if_present {
            IfPresent::Replace => PUT_CLIENT,
            IfPresent::Keep => CREATE_CLIENT,
        })
        .bind(client.name.clone())
        .bind(client.address.clone())
        .bind(secret.to_owned())
        .bind(client.require_message_authenticator)
        .bind(client.mac_authentication)
        .bind(client.status_server);
        self.put(span("INSERT", "ulna_clients"), statement).await
    }

    pub async fn change_client(
        &self,
        name: &str,
        change: &ClientChange,
    ) -> Result<Option<ClientEntry>, sqlx::Error> {
        let statement = sqlx::query(CHANGE_CLIENT)
            .bind(name.to_owned())
            .bind(change.address.clone())
            .bind(change.secret.clone())
            .bind(change.require_message_authenticator)
            .bind(change.mac_authentication)
            .bind(change.status_server);
        self.one(span("UPDATE", "ulna_clients"), statement).await
    }

    pub async fn delete_client(&self, name: &str) -> Result<bool, sqlx::Error> {
        self.delete(span("DELETE", "ulna_clients"), DELETE_CLIENT, name)
            .await
    }
}
