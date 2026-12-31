//! The statements for `ulna_users`.

use sqlx::{FromRow, Row, postgres::PgRow};
use ulna_auth::VlanId;

use super::{
    super::{PostgreSql, span},
    Statement, created, number,
};
use crate::admin::{IfPresent, NewPassword, PasswordKind, Put, UserChange, UserEntry};

/// Never the passwords themselves.
macro_rules! user {
    () => {
        "name, password_hash IS NOT NULL AS hash, nt_hash IS NOT NULL AS nt, \
         password IS NOT NULL AS cleartext, vlan"
    };
}

const LIST_USERS: &str = concat!(
    "SELECT ",
    user!(),
    " FROM ulna_users WHERE name > $1 \
     AND strpos(lower(name), lower($3)) > 0 ORDER BY name LIMIT $2"
);

const GET_USER: &str = concat!("SELECT ", user!(), " FROM ulna_users WHERE name = $1");

const CREATE_USER: &str = concat!(
    "INSERT INTO ulna_users (name, password_hash, nt_hash, password, vlan) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (name) DO NOTHING RETURNING ",
    user!(),
    created!()
);

const PUT_USER: &str = concat!(
    "INSERT INTO ulna_users (name, password_hash, nt_hash, password, vlan) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (name) DO UPDATE SET \
     password_hash = excluded.password_hash, nt_hash = excluded.nt_hash, \
     password = excluded.password, vlan = excluded.vlan RETURNING ",
    user!(),
    created!()
);

const CHANGE_USER: &str = concat!(
    "UPDATE ulna_users SET \
     password_hash = CASE WHEN $2 THEN $3 ELSE password_hash END, \
     nt_hash = CASE WHEN $2 THEN $4 ELSE nt_hash END, \
     password = CASE WHEN $2 THEN $5 ELSE password END, \
     vlan = CASE WHEN $6 THEN $7 ELSE vlan END WHERE name = $1 RETURNING ",
    user!()
);

const DELETE_USER: &str = "DELETE FROM ulna_users WHERE name = $1";

impl FromRow<'_, PgRow> for UserEntry {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let columns = (
            row.try_get("hash")?,
            row.try_get("nt")?,
            row.try_get("cleartext")?,
        );
        Ok(Self {
            name: row.try_get("name")?,
            password: match columns {
                (true, false, false) => Some(PasswordKind::Hash),
                (false, true, false) => Some(PasswordKind::NtHash),
                (false, false, true) => Some(PasswordKind::Cleartext),
                _ => None,
            },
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
        password: &NewPassword,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<UserEntry>, sqlx::Error> {
        let statement = sqlx::query(match if_present {
            IfPresent::Replace => PUT_USER,
            IfPresent::Keep => CREATE_USER,
        })
        .bind(name.to_owned());
        let statement = bind_password(statement, Some(password)).bind(number(vlan));
        self.put(span("INSERT", "ulna_users"), statement).await
    }

    pub async fn change_user(
        &self,
        name: &str,
        change: &UserChange,
    ) -> Result<Option<UserEntry>, sqlx::Error> {
        let statement = sqlx::query(CHANGE_USER)
            .bind(name.to_owned())
            .bind(change.password.is_some());
        let statement = bind_password(statement, change.password.as_ref())
            .bind(change.vlan.is_some())
            .bind(number(change.vlan.flatten()));
        self.one(span("UPDATE", "ulna_users"), statement).await
    }

    pub async fn delete_user(&self, name: &str) -> Result<bool, sqlx::Error> {
        self.delete(span("DELETE", "ulna_users"), DELETE_USER, name)
            .await
    }
}

/// For the columns `password_hash`, `nt_hash` and `password`.
fn bind_password(statement: Statement, password: Option<&NewPassword>) -> Statement {
    let column = |kind| {
        password
            .filter(|p| p.kind == kind)
            .map(|p| p.value.to_string())
    };
    statement
        .bind(column(PasswordKind::Hash))
        .bind(column(PasswordKind::NtHash))
        .bind(column(PasswordKind::Cleartext))
}
