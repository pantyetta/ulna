//! Changing the tables (design 0015): what the statements for each of them
//! have in common.

mod clients;
mod devices;
mod users;

use sqlx::{FromRow, Postgres, Row, postgres::PgArguments, postgres::PgRow, query::Query};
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
    async fn list<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        sql: &'static str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<T>, sqlx::Error> {
        let rows = sqlx::query(sql)
            .bind(after.to_owned())
            .bind(limit)
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(T::from_row).collect()
    }

    async fn one<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        statement: Statement,
    ) -> Result<Option<T>, sqlx::Error> {
        let row = statement.fetch_optional(self.pool()).await?;
        row.as_ref().map(T::from_row).transpose()
    }

    async fn put<T: for<'r> FromRow<'r, PgRow>>(
        &self,
        statement: Statement,
    ) -> Result<Put<T>, sqlx::Error> {
        let Some(row) = statement.fetch_optional(self.pool()).await? else {
            return Ok(Put::Kept);
        };
        let entry = T::from_row(&row)?;
        Ok(if row.try_get("created")? {
            Put::Created(entry)
        } else {
            Put::Replaced(entry)
        })
    }

    async fn delete(&self, sql: &'static str, name: &str) -> Result<bool, sqlx::Error> {
        let statement = sqlx::query(sql).bind(name.to_owned());
        Ok(statement.execute(self.pool()).await?.rows_affected() > 0)
    }
}

fn number(vlan: Option<VlanId>) -> Option<i32> {
    vlan.map(|v| v.number().into())
}
