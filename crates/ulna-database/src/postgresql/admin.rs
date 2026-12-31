//! Changing the tables (design 0015): what the statements for each of them
//! have in common.

mod clients;
mod devices;
mod radsec_clients;
mod sessions;
mod users;

use sqlx::{FromRow, Postgres, Row, postgres::PgArguments, postgres::PgRow, query::Query};
use tracing::{Instrument, Span};
use ulna_auth::VlanId;

use super::PostgreSql;
use crate::admin::Put;

/// Whether the row is new: only a replaced one was locked by this transaction.
macro_rules! created {
    () => {
        ", (xmax = 0) AS created"
    };
}
use created;

type Statement = Query<'static, Postgres, PgArguments>;

impl PostgreSql {
    /// `sql` gets `after`, `limit` and `search`, in this order.
    async fn list<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        span: Span,
        sql: &'static str,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<T>, sqlx::Error> {
        let rows = sqlx::query(sql)
            .bind(after.to_owned())
            .bind(limit)
            .bind(search.to_owned())
            .fetch_all(self.pool())
            .instrument(span)
            .await?;
        rows.iter().map(T::from_row).collect()
    }

    async fn one<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        span: Span,
        statement: Statement,
    ) -> Result<Option<T>, sqlx::Error> {
        let row = statement
            .fetch_optional(self.pool())
            .instrument(span)
            .await?;
        row.as_ref().map(T::from_row).transpose()
    }

    async fn put<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        span: Span,
        statement: Statement,
    ) -> Result<Put<T>, sqlx::Error> {
        let Some(row) = statement
            .fetch_optional(self.pool())
            .instrument(span)
            .await?
        else {
            return Ok(Put::Kept);
        };
        let entry = T::from_row(&row)?;
        Ok(if row.try_get("created")? {
            Put::Created(entry)
        } else {
            Put::Replaced(entry)
        })
    }

    async fn delete(&self, span: Span, sql: &'static str, name: &str) -> Result<bool, sqlx::Error> {
        let statement = sqlx::query(sql).bind(name.to_owned());
        Ok(statement
            .execute(self.pool())
            .instrument(span)
            .await?
            .rows_affected()
            > 0)
    }
}

fn number(vlan: Option<VlanId>) -> Option<i32> {
    vlan.map(|v| v.number().into())
}
