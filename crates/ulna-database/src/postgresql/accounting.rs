//! The statements for `ulna_sessions` that record connections.

use sqlx::{Postgres, Transaction, postgres::PgQueryResult};
use tracing::Instrument;
use ulna_auth::{AccountingRecord, Report, Session};

use super::{PostgreSql, span};
use crate::accounting::{Known, LOST, Place, SECOND, Times, place};

/// Reports about the same connection take turns, whichever server gets them.
const TAKE_TURN: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
const NOW: &str = "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint";
const KNOWN: &str = "SELECT id, \
     (extract(epoch FROM started_at) * 1000000)::bigint, \
     (extract(epoch FROM updated_at) * 1000000)::bigint, \
     (extract(epoch FROM stopped_at) * 1000000)::bigint, \
     terminate_cause IS NOT DISTINCT FROM $4 \
     FROM ulna_sessions WHERE client = $1 AND nas = $2 AND session_id = $3 \
     ORDER BY id DESC LIMIT 5 FOR UPDATE";
const INSERT: &str = "INSERT INTO ulna_sessions (started_at, updated_at, stopped_at, \
     multi_session_id, user_name, calling_station, called_station, nas_port, framed_ip, \
     duration_seconds, input_octets, output_octets, input_packets, output_packets, \
     terminate_cause, client, nas, session_id) \
     VALUES (to_timestamp($1::float8 / 1000000), to_timestamp($2::float8 / 1000000), \
     to_timestamp($3::float8 / 1000000), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
     $16, $17, $18)";
/// A report without a value, or with a smaller one, does not take anything away.
const UPDATE: &str = "UPDATE ulna_sessions SET \
     started_at = to_timestamp($1::float8 / 1000000), \
     updated_at = to_timestamp($2::float8 / 1000000), \
     stopped_at = to_timestamp($3::float8 / 1000000), \
     multi_session_id = coalesce($4, multi_session_id), \
     user_name = CASE WHEN $18 THEN coalesce(user_name, $5) ELSE coalesce($5, user_name) END, \
     calling_station = coalesce($6, calling_station), \
     called_station = coalesce($7, called_station), \
     nas_port = coalesce($8, nas_port), \
     framed_ip = coalesce($9, framed_ip), \
     duration_seconds = greatest($10, duration_seconds), \
     input_octets = greatest($11, input_octets), \
     output_octets = greatest($12, output_octets), \
     input_packets = greatest($13, input_packets), \
     output_packets = greatest($14, output_packets), \
     terminate_cause = CASE WHEN $16 THEN $15 ELSE coalesce($15, terminate_cause) END \
     WHERE id = $17";
const NAS_RESTARTED: &str = "UPDATE ulna_sessions \
     SET stopped_at = updated_at, terminate_cause = $3 \
     WHERE client = $1 AND nas = $2 AND stopped_at IS NULL \
     AND updated_at <= clock_timestamp() - make_interval(secs => $4)";
const CAN_RECORD: &str = "SELECT has_table_privilege('ulna_sessions', 'SELECT') \
     AND has_table_privilege('ulna_sessions', 'INSERT') \
     AND has_table_privilege('ulna_sessions', 'UPDATE') \
     AND has_table_privilege('ulna_sessions', 'DELETE')";
const OPEN: &str =
    "SELECT client, count(*) FROM ulna_sessions WHERE stopped_at IS NULL GROUP BY client";
/// Only some at once, so that no transaction takes long, and none that another
/// server is deleting.
const PRUNE: &str = "DELETE FROM ulna_sessions WHERE id IN (SELECT id FROM ulna_sessions \
     WHERE coalesce(stopped_at, updated_at) < now() - make_interval(days => $1) LIMIT 10000 \
     FOR UPDATE SKIP LOCKED)";

type Row = (i64, i64, i64, Option<i64>, bool);

impl PostgreSql {
    pub async fn record(&self, client: &str, record: &AccountingRecord) -> Result<(), sqlx::Error> {
        let nas = &record.nas;
        match &record.report {
            Report::Session(session) => {
                let work = self.record_session(client, nas, record.delay, session);
                work.instrument(span("UPSERT", "ulna_sessions")).await
            }
            Report::NasStarted | Report::NasStopping => sqlx::query(NAS_RESTARTED)
                .bind(client)
                .bind(nas)
                .bind(LOST)
                .bind(f64::from(record.delay))
                .execute(self.pool())
                .instrument(span("UPDATE", "ulna_sessions"))
                .await
                .map(drop),
        }
    }

    async fn record_session(
        &self,
        client: &str,
        nas: &str,
        delay: u32,
        session: &Session,
    ) -> Result<(), sqlx::Error> {
        let mut transaction = self.pool().begin().await?;
        let id = &session.session_id;
        sqlx::query(TAKE_TURN)
            .bind(format!("ulna_sessions {client:?} {nas:?} {id:?}"))
            .execute(&mut *transaction)
            .await?;
        let now: i64 = sqlx::query_scalar(NOW).fetch_one(&mut *transaction).await?;
        let known: Vec<Row> = sqlx::query_as(KNOWN)
            .bind(client)
            .bind(nas)
            .bind(id)
            .bind(LOST)
            .fetch_all(&mut *transaction)
            .await?;
        let known: Vec<_> = known
            .into_iter()
            .map(|(id, started_at, updated_at, stopped_at, lost)| Known {
                id,
                started_at,
                updated_at,
                stopped_at,
                lost,
            })
            .collect();
        let at = now - i64::from(delay) * SECOND;
        match place(&known, session.event, at, session.duration) {
            Place::New(times) => insert(&mut transaction, client, nas, session, times).await?,
            Place::Known {
                id,
                times,
                found_again,
            } => update(&mut transaction, id, session, times, found_again).await?,
        };
        transaction.commit().await
    }

    pub async fn can_record(&self) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(CAN_RECORD).fetch_one(self.pool()).await
    }

    pub async fn open_sessions(&self) -> Result<Vec<(String, i64)>, sqlx::Error> {
        sqlx::query_as(OPEN).fetch_all(self.pool()).await
    }

    pub async fn prune_sessions(&self, days: i32) -> Result<u64, sqlx::Error> {
        let result = sqlx::query(PRUNE).bind(days).execute(self.pool()).await?;
        Ok(result.rows_affected())
    }
}

/// Binds what INSERT and UPDATE have in common: the first 15 values.
macro_rules! with_session {
    ($sql:expr, $times:expr, $session:expr) => {
        sqlx::query($sql)
            .bind($times.started_at)
            .bind($times.updated_at)
            .bind($times.stopped_at)
            .bind(&$session.multi_session_id)
            .bind(&$session.user_name)
            .bind(&$session.calling_station)
            .bind(&$session.called_station)
            .bind(&$session.nas_port)
            .bind(&$session.framed_ip)
            .bind($session.duration.map(i64::from))
            .bind($session.input_octets.map(clamp))
            .bind($session.output_octets.map(clamp))
            .bind($session.input_packets.map(i64::from))
            .bind($session.output_packets.map(i64::from))
            .bind(&$session.terminate_cause)
    };
}

/// PostgreSQL has no unsigned numbers. Nobody transfers eight exabytes.
fn clamp(octets: u64) -> i64 {
    i64::try_from(octets).unwrap_or(i64::MAX)
}

async fn insert(
    transaction: &mut Transaction<'_, Postgres>,
    client: &str,
    nas: &str,
    session: &Session,
    times: Times,
) -> Result<PgQueryResult, sqlx::Error> {
    with_session!(INSERT, times, session)
        .bind(client)
        .bind(nas)
        .bind(&session.session_id)
        .execute(&mut **transaction)
        .await
}

/// `found_again` takes away the cause of an end that was none.
async fn update(
    transaction: &mut Transaction<'_, Postgres>,
    id: i64,
    session: &Session,
    times: Times,
    found_again: bool,
) -> Result<PgQueryResult, sqlx::Error> {
    with_session!(UPDATE, times, session)
        .bind(found_again)
        .bind(id)
        .bind(session.user_name_is_outer)
        .execute(&mut **transaction)
        .await
}
