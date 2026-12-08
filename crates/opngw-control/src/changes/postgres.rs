//! PostgreSQL change streams (ADR-0128 §4): a logical replication slot with the `test_decoding`
//! plugin, read by the control plane through the runner's `Queries` call as the instance's
//! `<database>_changes` role (`LOGIN REPLICATION`, trusted only over the container's loopback).
//!
//! Reading peeks (`pg_logical_slot_peek_changes`): nothing is consumed by a read. The statement
//! numbers the decoded rows, groups them by transaction (a `BEGIN` row starts one) and gives every
//! change its transaction's commit LSN and its position in it, which make the cursor
//! `<lsn>-<n>`. The slot is advanced past whole transactions only, so a transaction is either
//! still readable in full or gone.

use std::collections::HashMap;

use serde_json::{Map, Value};
use uuid::Uuid;

use super::{Batch, Captures, ChangeType, event, safe_integer};
use crate::api::AppState;
use crate::postgres::Instance;
use crate::realtime_changes::QueryRunner;

/// The slot of a stream.
pub const SLOT: &str = "opngw_changes";
/// Changes decoded at most per statement (whole transactions are always decoded together).
const DECODE: u32 = 10_000;
/// Statement timeout of the stream's statements.
const TIMEOUT_MS: u32 = 30_000;
/// How long the control plane waits for the runner.
const WAIT: std::time::Duration = std::time::Duration::from_secs(45);

/// Where a PostgreSQL stream is read: the instance, the runner that runs it and the slot
/// ([`SLOT`] for the stream, [`opngw_core::manifest::POSTGRES_REALTIME_SLOT`] for its realtime
/// tail, ADR-0170 §5).
#[derive(Debug, Clone)]
pub struct Target {
    pub node: Uuid,
    pub instance: Instance,
    pub role: String,
    pub slot: &'static str,
}

impl Target {
    /// The same instance with the realtime tail's slot (ADR-0170 §5): read, advanced, created and
    /// dropped by the same functions, as the same role, independent of the stream's own slot.
    #[must_use]
    pub fn realtime(&self) -> Self {
        Self {
            slot: opngw_core::manifest::POSTGRES_REALTIME_SLOT,
            ..self.clone()
        }
    }
}

/// The running instance of an application's PostgreSQL resource; none while it does not run.
///
/// # Errors
///
/// A store failure.
pub async fn target(
    state: &AppState,
    application: Uuid,
    manifest: &opngw_core::manifest::Manifest,
    (environment, resource): (&str, &str),
) -> Result<Option<Target>, String> {
    let Some(instance) =
        crate::postgres::environment_instance(application, manifest, environment, resource)
    else {
        return Ok(None);
    };
    let node = state
        .runners
        .application_containers(application)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|c| {
            c.workload_id == instance.workload_id
                && c.replica == 0
                && matches!(c.state.as_str(), "running" | "healthy")
        })
        .map(|c| c.node_id);
    Ok(node.map(|node| Target {
        node,
        role: opngw_core::manifest::postgres_changes_role(&instance.role_base),
        instance,
        slot: SLOT,
    }))
}

/// Runs one statement as the stream's role on the instance's runner (the runner hub in
/// production, [`crate::realtime_changes::HubRunner`]); an SQL error is an error with its
/// SQLSTATE.
async fn run(
    runner: &dyn QueryRunner,
    target: &Target,
    sql: String,
    (write, max_rows): (bool, u32),
) -> Result<opngw_proto::runner::QueryAnswer, String> {
    let query = opngw_proto::runner::Query {
        workload: target.instance.workload_id.clone(),
        user: target.role.clone(),
        database: target.instance.database.clone(),
        sql,
        write,
        max_rows,
        timeout_ms: TIMEOUT_MS,
        ..Default::default()
    };
    let answer = runner.query(target.node, query, WAIT).await?;
    if !answer.error.is_empty() {
        return Err(answer.error);
    }
    if !answer.sqlstate.is_empty() {
        return Err(format!("{} (SQLSTATE {})", answer.message, answer.sqlstate));
    }
    Ok(answer)
}

fn text(row: &opngw_proto::runner::QueryRow, i: usize) -> Option<&str> {
    row.values
        .get(i)
        .filter(|v| !v.null)
        .map(|v| v.text.as_str())
}

/// What [`prepare`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Ready,
    Created,
    /// PostgreSQL invalidated the slot (it fell more than `max_slot_wal_keep_size` behind); it
    /// was recreated and the events between are lost.
    Reset,
}

/// Creates the slot when it is missing, and recreates it when PostgreSQL invalidated it.
///
/// # Errors
///
/// The runner or the instance failed (also: the instance predates the stream's role and has not
/// been restarted with the new start script yet).
pub async fn prepare(runner: &dyn QueryRunner, target: &Target) -> Result<Slot, String> {
    let answer = run(
        runner,
        target,
        format!(
            "SELECT plugin, coalesce(wal_status, '') FROM pg_replication_slots \
             WHERE slot_name = '{}'",
            target.slot
        ),
        (false, 1),
    )
    .await?;
    let found = answer.rows.first().map(|row| {
        (
            text(row, 0).unwrap_or_default(),
            text(row, 1).unwrap_or_default(),
        )
    });
    let create = format!(
        "SELECT pg_create_logical_replication_slot('{}', 'test_decoding')",
        target.slot
    );
    match found {
        None => {
            run(runner, target, create, (true, 1)).await?;
            Ok(Slot::Created)
        }
        Some((plugin, status)) if plugin != "test_decoding" || status == "lost" => {
            run(
                runner,
                target,
                format!("SELECT pg_drop_replication_slot('{}')", target.slot),
                (true, 1),
            )
            .await?;
            run(runner, target, create, (true, 1)).await?;
            Ok(Slot::Reset)
        }
        Some(_) => Ok(Slot::Ready),
    }
}

/// Drops the slot (the stream was turned off), so it holds no WAL.
///
/// # Errors
///
/// The runner or the instance failed.
pub async fn stop(runner: &dyn QueryRunner, target: &Target) -> Result<(), String> {
    run(
        runner,
        target,
        format!(
            "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots \
             WHERE slot_name = '{}'",
            target.slot
        ),
        (true, 1),
    )
    .await
    .map(|_| ())
}

/// A cursor: commit LSN and position in the transaction.
#[must_use]
pub fn cursor(lsn: u64, position: u64) -> String {
    format!("{lsn:016x}-{position:08x}")
}

/// The commit LSN and position of a cursor.
#[must_use]
pub fn parse_cursor(cursor: &str) -> Option<(u64, u64)> {
    let (lsn, position) = cursor.split_once('-')?;
    (lsn.len() == 16 && position.len() == 8).then_some(())?;
    Some((
        u64::from_str_radix(lsn, 16).ok()?,
        u64::from_str_radix(position, 16).ok()?,
    ))
}

/// An LSN in PostgreSQL's text form (`16/B374D848`) as a number.
#[must_use]
pub fn lsn(text: &str) -> Option<u64> {
    let (high, low) = text.split_once('/')?;
    Some((u64::from_str_radix(high, 16).ok()? << 32) | u64::from_str_radix(low, 16).ok()?)
}

/// A number as PostgreSQL's LSN literal.
fn lsn_literal(lsn: u64) -> String {
    format!("'{:X}/{:X}'::pg_lsn", lsn >> 32, lsn & 0xffff_ffff)
}

/// The statement that reads the source: the stats (events, the oldest one's commit, the newest
/// cursor) in every row, and up to `limit` changes after `after` (none: from the start).
fn read_sql(slot: &str, after: Option<(u64, u64)>, limit: usize) -> String {
    let (after_lsn, after_position) = after.unwrap_or((0, 0));
    let floor = if after.is_some() {
        format!(
            "(commit_lsn, i) > ({}, {after_position})",
            lsn_literal(after_lsn)
        )
    } else {
        "true".to_owned()
    };
    format!(
        "WITH p AS (SELECT lsn, data, n, sum(CASE WHEN data LIKE 'BEGIN%' THEN 1 ELSE 0 END) \
           OVER (ORDER BY n) AS x FROM pg_logical_slot_peek_changes('{slot}', NULL, {DECODE}, \
           'include-timestamp', '1', 'skip-empty-xacts', '1') WITH ORDINALITY AS t(lsn, xid, data, n)), \
         c AS (SELECT n, data, \
           max(CASE WHEN data LIKE 'COMMIT%' THEN lsn END) OVER (PARTITION BY x) AS commit_lsn, \
           max(CASE WHEN data LIKE 'COMMIT%' THEN data END) OVER (PARTITION BY x) AS committed, \
           row_number() OVER (PARTITION BY x ORDER BY n) - 1 AS i FROM p), \
         e AS (SELECT * FROM c WHERE data LIKE 'table %' AND commit_lsn IS NOT NULL), \
         s AS (SELECT count(*) AS pending, \
           (SELECT committed FROM e ORDER BY n LIMIT 1) AS oldest, \
           (SELECT commit_lsn::text || ' ' || i FROM e ORDER BY n DESC LIMIT 1) AS newest FROM e) \
         SELECT r.commit_lsn::text, r.i, r.committed, r.data, s.pending, s.oldest, s.newest \
         FROM s LEFT JOIN LATERAL (SELECT * FROM e WHERE {floor} ORDER BY n LIMIT {limit}) r ON true \
         ORDER BY r.n"
    )
}

/// Every table of the database as `schema.table` and whether row-level security is enabled on
/// it: the default of realtime DELETE events follows it (ADR-0170 §2).
///
/// # Errors
///
/// The runner or the instance failed.
pub async fn row_security(
    runner: &dyn QueryRunner,
    target: &Target,
) -> Result<Vec<(String, bool)>, String> {
    let answer = run(
        runner,
        target,
        "SELECT n.nspname || '.' || c.relname, c.relrowsecurity::text FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') \
         AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
         AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname NOT LIKE 'opngw\\_%' \
         ORDER BY 1"
            .to_owned(),
        (false, 20_000),
    )
    .await?;
    Ok(answer
        .rows
        .iter()
        .filter_map(|row| Some((text(row, 0)?.to_owned(), text(row, 1)? == "true")))
        .collect())
}

/// The primary key columns of every table of the database that has one.
async fn primary_keys(
    runner: &dyn QueryRunner,
    target: &Target,
) -> Result<HashMap<(String, String), Vec<String>>, String> {
    let answer = run(
        runner,
        target,
        "SELECT n.nspname, c.relname, (SELECT json_agg(a.attname ORDER BY k.o) \
         FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, o) \
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum)::text \
         FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE i.indisprimary AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
         AND n.nspname NOT LIKE 'pg\\_%'"
            .to_owned(),
        (false, 20_000),
    )
    .await?;
    Ok(answer
        .rows
        .iter()
        .filter_map(|row| {
            let columns: Vec<String> = serde_json::from_str(text(row, 2)?).ok()?;
            Some((
                (text(row, 0)?.to_owned(), text(row, 1)?.to_owned()),
                columns,
            ))
        })
        .collect())
}

/// Reads the source: its stats and up to `limit` events after `after`, of the tables `captures`
/// accepts (others are skipped, and so are schemas starting with `opngw_`).
///
/// # Errors
///
/// The runner or the instance failed, or the cursor is not one of this engine.
pub async fn read(
    runner: &dyn QueryRunner,
    target: &Target,
    (resource, after, limit): (&str, Option<&str>, usize),
    captures: Captures<'_>,
) -> Result<Batch, String> {
    let after = after
        .map(|c| parse_cursor(c).ok_or_else(|| "the cursor is not a PostgreSQL cursor".to_owned()))
        .transpose()?;
    let answer = run(
        runner,
        target,
        read_sql(target.slot, after, limit),
        (false, u32::try_from(limit + 1).unwrap_or(u32::MAX)),
    )
    .await?;
    let mut batch = Batch::default();
    if let Some(first) = answer.rows.first() {
        batch.pending = text(first, 4).and_then(|n| n.parse().ok()).unwrap_or(0);
        batch.oldest_ms = text(first, 5).and_then(commit_ms);
        batch.newest = text(first, 6).and_then(|newest| {
            let (lsn_text, position) = newest.split_once(' ')?;
            Some(cursor(lsn(lsn_text)?, position.parse().ok()?))
        });
    }
    let mut keys: Option<HashMap<(String, String), Vec<String>>> = None;
    for row in &answer.rows {
        let (Some(commit), Some(position), Some(data)) = (
            text(row, 0).and_then(lsn),
            text(row, 1).and_then(|p| p.parse::<u64>().ok()),
            text(row, 3),
        ) else {
            continue;
        };
        let cursor = cursor(commit, position);
        batch.last = Some(cursor.clone());
        let Some(change) = parse_change(data) else {
            continue;
        };
        if change.schema.starts_with("opngw_")
            || !captures(&format!("{}.{}", change.schema, change.table))
        {
            continue;
        }
        if keys.is_none() {
            keys = Some(primary_keys(runner, target).await?);
        }
        let key = keys
            .as_ref()
            .and_then(|k| k.get(&(change.schema.clone(), change.table.clone())));
        let at = text(row, 2).and_then(commit_ms).unwrap_or_default();
        batch
            .events
            .push(change.event(resource, &cursor, at, key.map(Vec::as_slice)));
    }
    Ok(batch)
}

/// Advances the slot past every transaction that committed before `through`'s transaction, or
/// before `older_than_ms` (Unix milliseconds): their WAL can go.
///
/// # Errors
///
/// The runner or the instance failed.
pub async fn trim(
    runner: &dyn QueryRunner,
    target: &Target,
    through: Option<&str>,
    older_than_ms: i64,
) -> Result<(), String> {
    let before = through.and_then(parse_cursor).map_or_else(
        || "false".to_owned(),
        |(l, _)| format!("lsn < {}", lsn_literal(l)),
    );
    let seconds = older_than_ms.div_euclid(1000);
    let slot = target.slot;
    run(
        runner,
        target,
        format!(
            "SELECT pg_replication_slot_advance('{slot}', l + 1) FROM (SELECT max(lsn) AS l \
             FROM pg_logical_slot_peek_changes('{slot}', NULL, {DECODE}, 'include-timestamp', \
             '1', 'skip-empty-xacts', '1') WHERE data LIKE 'COMMIT%' AND ({before} OR \
             substring(data FROM '\\(at (.+)\\)$')::timestamptz < to_timestamp({seconds}))) s \
             WHERE l IS NOT NULL"
        ),
        (true, 1),
    )
    .await
    .map(|_| ())
}

/// The commit time of a `COMMIT … (at 2026-12-05 13:30:18.163407+00)` row, in Unix milliseconds.
fn commit_ms(row: &str) -> Option<i64> {
    let at = row.rsplit_once("(at ")?.1.strip_suffix(')')?;
    timestamp_ms(at)
}

/// PostgreSQL's `timestamptz` text (ISO style: `2026-12-05 13:30:18.163407+00`, the offset also
/// `+05:30`) in Unix milliseconds.
fn timestamp_ms(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once(' ')?;
    let sign_at = rest.rfind(['+', '-'])?;
    let (clock, offset) = rest.split_at(sign_at);
    let mut date_parts = date.split('-').map(str::parse::<i32>);
    let (year, month, day) = (
        date_parts.next()?.ok()?,
        date_parts.next()?.ok()?,
        date_parts.next()?.ok()?,
    );
    let (whole, fraction) = clock.split_once('.').unwrap_or((clock, "0"));
    let mut clock_parts = whole.split(':').map(str::parse::<u8>);
    let (hour, minute, second) = (
        clock_parts.next()?.ok()?,
        clock_parts.next()?.ok()?,
        clock_parts.next()?.ok()?,
    );
    let micros: u32 = format!("{fraction:0<6}").get(..6)?.parse().ok()?;
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let mut offset_parts = offset[1..].split(':').map(str::parse::<i8>);
    let offset_hours = offset_parts.next()?.ok()?;
    let offset_minutes = offset_parts.next().transpose().ok()?.unwrap_or(0);
    let at = time::PrimitiveDateTime::new(
        time::Date::from_calendar_date(
            year,
            time::Month::try_from(u8::try_from(month).ok()?).ok()?,
            u8::try_from(day).ok()?,
        )
        .ok()?,
        time::Time::from_hms_micro(hour, minute, second, micros).ok()?,
    )
    .assume_offset(time::UtcOffset::from_hms(sign * offset_hours, sign * offset_minutes, 0).ok()?);
    i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok()
}

/// A column of a decoded tuple: name, type as `format_type` prints it, value (none: an unchanged
/// value stored out of line, which logical decoding does not carry).
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub name: String,
    pub kind: String,
    pub value: Option<Value>,
}

/// One change as `test_decoding` prints it.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub schema: String,
    pub table: String,
    pub kind: ChangeType,
    /// The new tuple (`INSERT`, `UPDATE`).
    pub new: Option<Vec<Column>>,
    /// The old key, or the whole old row with `REPLICA IDENTITY FULL` (`UPDATE` when the key
    /// changed or the identity is full, `DELETE` unless the table has no identity).
    pub old: Option<Vec<Column>>,
}

fn object(columns: &[Column]) -> Map<String, Value> {
    columns
        .iter()
        .filter_map(|c| Some((c.name.clone(), c.value.clone()?)))
        .collect()
}

impl Change {
    /// The event (ADR-0128 §2) with the primary key columns `key` (none: the table has none).
    #[must_use]
    pub fn event(&self, resource: &str, cursor: &str, at_ms: i64, key: Option<&[String]>) -> Value {
        let record = self.new.as_deref().map(object);
        let old_full = self.old.as_deref().map(object);
        let pick = |from: &Map<String, Value>| -> Option<Map<String, Value>> {
            key.filter(|k| !k.is_empty())?
                .iter()
                .map(|k| Some((k.clone(), from.get(k)?.clone())))
                .collect()
        };
        let old_record = match self.kind {
            ChangeType::Insert | ChangeType::Truncate => None,
            ChangeType::Update => old_full.or_else(|| record.as_ref().and_then(pick)),
            ChangeType::Delete => old_full,
        };
        let primary_key = match self.kind {
            ChangeType::Delete => old_record.as_ref().and_then(pick),
            ChangeType::Insert | ChangeType::Update => record.as_ref().and_then(pick),
            ChangeType::Truncate => None,
        };
        event(
            (resource, "postgres", cursor),
            (self.kind, &self.schema, &self.table),
            at_ms,
            (primary_key, record, old_record),
        )
    }
}

/// A row of `test_decoding`: `table <schema>.<table>: <OP>: <tuple>`; `UPDATE` may start with
/// `old-key: <tuple> new-tuple: `, `DELETE` and `INSERT` may be `(no-tuple-data)`. Identifiers
/// are quoted as `quote_identifier` does, values as `name[type]:value` with text in single quotes.
#[must_use]
pub fn parse_change(row: &str) -> Option<Change> {
    let rest = row.strip_prefix("table ")?;
    let (schema, rest) = identifier(rest, '.')?;
    let rest = rest.strip_prefix('.')?;
    let (table, rest) = identifier(rest, ':')?;
    let rest = rest.strip_prefix(": ")?;
    let (op, rest) = rest.split_once(':')?;
    let rest = rest.strip_prefix(' ').unwrap_or(rest);
    let kind = match op {
        "INSERT" => ChangeType::Insert,
        "UPDATE" => ChangeType::Update,
        "DELETE" => ChangeType::Delete,
        "TRUNCATE" => ChangeType::Truncate,
        _ => return None,
    };
    let none = |text: &str| text.is_empty() || text == "(no-tuple-data)";
    let (new, old) = if kind == ChangeType::Truncate || none(rest) {
        (None, None)
    } else if kind == ChangeType::Insert {
        (Some(tuple(rest)?.0), None)
    } else if kind == ChangeType::Delete {
        (None, Some(tuple(rest)?.0))
    } else if let Some(old) = rest.strip_prefix("old-key: ") {
        let (old, after) = tuple(old)?;
        let new = after.strip_prefix("new-tuple: ")?;
        (Some(tuple(new)?.0), Some(old))
    } else {
        (Some(tuple(rest)?.0), None)
    };
    Some(Change {
        schema,
        table,
        kind,
        new,
        old,
    })
}

/// An identifier up to `end` (unquoted) or in double quotes with `""` for a quote.
fn identifier(text: &str, end: char) -> Option<(String, &str)> {
    if let Some(mut rest) = text.strip_prefix('"') {
        let mut out = String::new();
        loop {
            let at = rest.find('"')?;
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            if let Some(more) = rest.strip_prefix('"') {
                out.push('"');
                rest = more;
            } else {
                return Some((out, rest));
            }
        }
    }
    let at = text.find(end)?;
    Some((text[..at].to_owned(), &text[at..]))
}

/// The columns of a tuple, and what follows it (`new-tuple: …` after an old key).
fn tuple(mut text: &str) -> Option<(Vec<Column>, &str)> {
    let mut columns = Vec::new();
    while !text.is_empty() && !text.starts_with("new-tuple: ") {
        let (name, rest) = identifier(text, '[')?;
        let rest = rest.strip_prefix('[')?;
        let close = rest.find("]:")?;
        let kind = rest[..close].to_owned();
        let rest = &rest[close + 2..];
        let (value, rest) = if let Some(quoted) = rest.strip_prefix('\'') {
            let mut out = String::new();
            let mut rest = quoted;
            loop {
                let at = rest.find('\'')?;
                out.push_str(&rest[..at]);
                rest = &rest[at + 1..];
                if let Some(more) = rest.strip_prefix('\'') {
                    out.push('\'');
                    rest = more;
                } else {
                    break;
                }
            }
            (Some(typed(&kind, Some(&out), true)), rest)
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            let token = &rest[..end];
            let value = match token {
                "null" => Some(Value::Null),
                "unchanged-toast-datum" => None,
                _ => Some(typed(&kind, Some(token), false)),
            };
            (value, &rest[end..])
        };
        columns.push(Column { name, kind, value });
        text = rest.strip_prefix(' ').unwrap_or(rest);
    }
    Some((columns, text))
}

/// A value as JSON by its type (ADR-0083's rules): booleans, `smallint`/`integer`/`oid` and
/// finite floating point numbers as numbers, `json`/`jsonb` as JSON, `bigint`, `numeric` and
/// everything else as text.
/// A value of type `kind` (as `format_type` prints it) in an event: booleans, small integers and
/// floats as JSON, JSON as JSON, everything else as its text (`quoted`: `test_decoding` quoted
/// it, so it is text whatever the type says). Realtime checks read rows with it too, so a row
/// read under a subscriber's claims looks like the logged one (ADR-0170 §2).
#[must_use]
pub fn typed(kind: &str, text: Option<&str>, quoted: bool) -> Value {
    let Some(text) = text else {
        return Value::Null;
    };
    match kind {
        "boolean" if !quoted => Value::Bool(text == "true"),
        "smallint" | "integer" | "oid" if !quoted => text.parse::<i64>().map_or_else(
            |_| Value::String(text.to_owned()),
            |n| safe_integer(Value::from(n)),
        ),
        "real" | "double precision" if !quoted => text
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map_or_else(|| Value::String(text.to_owned()), Value::from),
        "json" | "jsonb" => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
        }
        _ => Value::String(text.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_of_test_decoding_become_changes() {
        let insert = parse_change(
            "table public.orders: INSERT: id[bigint]:1 status[text]:'new' total[numeric]:12.50 meta[jsonb]:'{\"a\": [1, 2]}' flag[boolean]:true big[text]:'it''s' n[integer]:7 f[double precision]:1.5 x[text]:null",
        )
        .unwrap();
        assert_eq!(insert.schema, "public");
        assert_eq!(insert.table, "orders");
        assert_eq!(insert.kind, ChangeType::Insert);
        assert_eq!(
            Value::Object(object(insert.new.as_ref().unwrap())),
            json!({ "id": "1", "status": "new", "total": "12.50", "meta": { "a": [1, 2] },
                    "flag": true, "big": "it's", "n": 7, "f": 1.5, "x": null })
        );
        let event = insert.event(
            "db",
            "0000000001c19238-00000001",
            1_700_000_000_123,
            Some(&["id".to_owned()][..]),
        );
        assert_eq!(event["primary_key"], json!({ "id": "1" }));
        assert_eq!(event["old_record"], Value::Null);
        assert_eq!(event["type"], "INSERT");
        assert_eq!(event["id"], "db:0000000001c19238-00000001");
        assert_eq!(event["commit_timestamp"], "2023-11-14T22:13:20.123Z");

        let moved = parse_change(
            "table public.orders: UPDATE: old-key: id[bigint]:1 new-tuple: id[bigint]:2 status[text]:'paid' big[text]:unchanged-toast-datum",
        )
        .unwrap();
        assert_eq!(moved.old.as_ref().unwrap().len(), 1);
        let event = moved.event("db", "c", 0, Some(&["id".to_owned()][..]));
        assert_eq!(event["old_record"], json!({ "id": "1" }));
        assert_eq!(event["record"], json!({ "id": "2", "status": "paid" }));
        assert_eq!(event["primary_key"], json!({ "id": "2" }));

        let same_key = parse_change("table public.orders: UPDATE: id[bigint]:3 status[text]:'s'")
            .unwrap()
            .event("db", "c", 0, Some(&["id".to_owned()][..]));
        assert_eq!(same_key["old_record"], json!({ "id": "3" }));

        let quoted = parse_change(
            "table billing.\"In voice\": INSERT: \"my col\"[integer]:5 \"x\"\"y\"[text]:'q' arr[integer[]]:'{1,2}' bits[bit(4)]:B'0101'",
        )
        .unwrap();
        assert_eq!(quoted.schema, "billing");
        assert_eq!(quoted.table, "In voice");
        assert_eq!(
            Value::Object(object(quoted.new.as_ref().unwrap())),
            json!({ "my col": 5, "x\"y": "q", "arr": "{1,2}", "bits": "B'0101'" })
        );

        let gone = parse_change("table public.nopk: DELETE: (no-tuple-data)").unwrap();
        let event = gone.event("db", "c", 0, None);
        assert_eq!(event["old_record"], Value::Null);
        assert_eq!(event["primary_key"], Value::Null);
        let deleted = parse_change("table public.orders: DELETE: id[bigint]:2")
            .unwrap()
            .event("db", "c", 0, Some(&["id".to_owned()][..]));
        assert_eq!(deleted["primary_key"], json!({ "id": "2" }));
        assert_eq!(deleted["record"], Value::Null);
        let truncated = parse_change("table public.nopk: TRUNCATE: (no-flags)").unwrap();
        assert_eq!(truncated.kind, ChangeType::Truncate);
        assert_eq!(truncated.event("db", "c", 0, None)["type"], "TRUNCATE");
        assert!(parse_change("BEGIN 12").is_none());
        assert!(parse_change("table public.t: MERGE: a[integer]:1").is_none());
        assert!(parse_change("table public.t: INSERT: a[integer").is_none());
    }

    #[test]
    fn cursors_order_as_strings() {
        let a = cursor(lsn("0/1C19238").unwrap(), 1);
        let b = cursor(lsn("0/1C193B8").unwrap(), 0);
        let c = cursor(lsn("16/B374D848").unwrap(), 2);
        assert!(a < b && b < c);
        assert_eq!(parse_cursor(&c), Some((0x16_B374_D848, 2)));
        assert_eq!(lsn_literal(0x16_B374_D848), "'16/B374D848'::pg_lsn");
        assert_eq!(parse_cursor("0000000000000042"), None);
    }

    #[test]
    fn commit_times_are_read() {
        assert_eq!(
            commit_ms("COMMIT 760 (at 2026-12-05 13:30:18.163407+00)"),
            timestamp_ms("2026-12-05 13:30:18.163+00")
        );
        assert_eq!(
            timestamp_ms("2026-12-05 15:30:18+02"),
            timestamp_ms("2026-12-05 13:30:18+00")
        );
        assert_eq!(
            timestamp_ms("2026-12-05 08:00:18.5-05:30"),
            timestamp_ms("2026-12-05 13:30:18.5+00")
        );
        assert_eq!(
            timestamp_ms("2023-11-14 22:13:20.123+00"),
            Some(1_700_000_000_123)
        );
    }

    #[test]
    fn reads_and_trims_are_bounded() {
        let sql = read_sql(SLOT, Some((0x1C1_9238, 3)), 500);
        assert!(sql.contains("(commit_lsn, i) > ('0/1C19238'::pg_lsn, 3)"));
        assert!(sql.contains("LIMIT 500"));
        assert!(read_sql(SLOT, None, 0).contains("WHERE true ORDER BY n LIMIT 0"));
    }
}
