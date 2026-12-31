//! The statements for `ulna_users`.

use sqlx::{FromRow, Row, postgres::PgRow};
use ulna_auth::VlanId;

use super::{
    super::{PostgreSql, span},
    created, number,
};
use crate::admin::{IfPresent, Put, UserChange, UserEntry};

const LIST_USERS: &str = "SELECT name, vlan FROM ulna_users WHERE name > $1 \
     AND strpos(lower(name), lower($3)) > 0 ORDER BY name LIMIT $2";

const GET_USER: &str = "SELECT name, vlan FROM ulna_users WHERE name = $1";

const CREATE_USER: &str = concat!(
    "INSERT INTO ulna_users (name, encrypted_password, vlan) \
     VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING RETURNING name, vlan",
    created!()
);

const PUT_USER: &str = concat!(
    "INSERT INTO ulna_users (name, encrypted_password, vlan) \
     VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET \
     encrypted_password = excluded.encrypted_password, vlan = excluded.vlan \
     RETURNING name, vlan",
    created!()
);

const CHANGE_USER: &str = "UPDATE ulna_users SET \
     encrypted_password = coalesce($2, encrypted_password), \
     vlan = CASE WHEN $3 THEN $4 ELSE vlan END WHERE name = $1 RETURNING name, vlan";

const DELETE_USER: &str = "DELETE FROM ulna_users WHERE name = $1";

impl FromRow<'_, PgRow> for UserEntry {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            vlan: row.try_get("vlan")?,
        })
    }
}

impl PostgreSql {
    pub async fn list_users(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<UserEntry>, sqlx::Error> {
        self.list(
            span("SELECT", "ulna_users"),
            LIST_USERS,
            search,
            after,
            limit,
        )
        .await
    }

    pub async fn get_user(&self, name: &str) -> Result<Option<UserEntry>, sqlx::Error> {
        self.one(
            span("SELECT", "ulna_users"),
            sqlx::query(GET_USER).bind(name.to_owned()),
        )
        .await
    }

    pub async fn put_user(
        &self,
        name: &str,
        encrypted_password: &str,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<UserEntry>, sqlx::Error> {
        let statement = sqlx::query(match if_present {
            IfPresent::Replace => PUT_USER,
            IfPresent::Keep => CREATE_USER,
        })
        .bind(name.to_owned())
        .bind(encrypted_password.to_owned())
        .bind(number(vlan));
        self.put(span("INSERT", "ulna_users"), statement).await
    }

    pub async fn change_user(
        &self,
        name: &str,
        change: &UserChange,
    ) -> Result<Option<UserEntry>, sqlx::Error> {
        let statement = sqlx::query(CHANGE_USER)
            .bind(name.to_owned())
            .bind(change.password.clone())
            .bind(change.vlan.is_some())
            .bind(number(change.vlan.flatten()));
        self.one(span("UPDATE", "ulna_users"), statement).await
    }

    pub async fn delete_user(&self, name: &str) -> Result<bool, sqlx::Error> {
        self.delete(span("DELETE", "ulna_users"), DELETE_USER, name)
            .await
    }
}
