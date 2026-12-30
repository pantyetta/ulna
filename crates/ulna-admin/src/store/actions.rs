//! The record of who did what.

use serde::Serialize;
use tracing::Instrument;

use super::{Store, span};
use crate::actor::Actor;

/// What someone does to what.
#[derive(Debug, Clone)]
pub struct Subject {
    pub action: &'static str,
    pub kind: &'static str,
    pub name: String,
    /// Which ones change; never their values.
    pub fields: Vec<String>,
}

#[derive(Serialize)]
pub struct Action {
    pub id: i64,
    pub at: String,
    pub administrator: String,
    pub address: String,
    pub action: String,
    pub kind: String,
    pub name: String,
    pub fields: Vec<String>,
    pub result: Option<String>,
}

type Row = (
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    Vec<String>,
    Option<String>,
);

impl From<Row> for Action {
    fn from(row: Row) -> Self {
        let (id, at, administrator, address, action, kind, name, fields, result) = row;
        Self {
            id,
            at,
            administrator,
            address,
            action,
            kind,
            name,
            fields,
            result,
        }
    }
}

impl Store {
    pub async fn begin_action(&self, by: &Actor, subject: &Subject) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "INSERT INTO actions (administrator, address, action, kind, name, fields)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(&by.administrator)
        .bind(&by.address)
        .bind(subject.action)
        .bind(subject.kind)
        .bind(&subject.name)
        .bind(&subject.fields)
        .fetch_one(&self.pool)
        .instrument(span("INSERT", "actions"))
        .await
    }

    pub async fn end_action(&self, id: i64, result: &str) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE actions SET result = $2 WHERE id = $1")
            .bind(id)
            .bind(result)
            .execute(&self.pool)
            .instrument(span("UPDATE", "actions"))
            .await
            .map(drop)
    }

    /// The newest first.
    pub async fn actions(
        &self,
        administrator: Option<&str>,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Vec<Action>, sqlx::Error> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS at,
                    administrator, address, action, kind, name, fields, result
             FROM actions
             WHERE ($1::text IS NULL OR administrator = $1) AND ($2::bigint IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
        )
        .bind(administrator)
        .bind(before)
        .bind(limit)
        .fetch_all(&self.pool)
        .instrument(span("SELECT", "actions"))
        .await?;
        Ok(rows.into_iter().map(Action::from).collect())
    }
}
