//! SQLite change streams (ADR-0128 §3): triggers that write the table, the operation and the
//! primary key of every changed row into `opngw_changes`, in the writing transaction. The control
//! plane keeps the triggers current with the schema and reads the rows the events name when it
//! reads the events. Everything goes through the database node's query API with the control
//! plane's token, like the queue dispatcher (ADR-0090).
//!
//! The triggers name only key columns: SQLite refuses `ALTER TABLE … DROP COLUMN` of a column a
//! trigger names, and key columns cannot be dropped.

use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex, PoisonError};

use base64::Engine as _;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{Batch, Captures, ChangeType, event, safe_integer};
use crate::api::AppState;

/// The change log (version 1).
pub const SCHEMA: [&str; 1] = [
    "CREATE TABLE IF NOT EXISTS opngw_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, tbl TEXT NOT NULL, op TEXT NOT NULL, pk TEXT, old_pk TEXT)",
];

/// Trigger names start with it.
const PREFIX: &str = "opngw_changes_";

/// The tables of the schema: name, whether it is `WITHOUT ROWID`, the length of its SQL and its
/// primary key columns in key order.
const TABLES: &str = "SELECT l.name, l.wr, length(m.sql), (SELECT json_group_array(k.name) FROM (SELECT name FROM pragma_table_info(l.name) WHERE pk > 0 ORDER BY pk) AS k) FROM pragma_table_list AS l JOIN sqlite_schema AS m ON m.type = 'table' AND m.name = l.name WHERE l.schema = 'main' AND l.type = 'table' ORDER BY l.name";
/// The stream's triggers.
const TRIGGERS: &str = "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'opngw\\_changes\\_%' ESCAPE '\\' ORDER BY name";

/// A table of the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    /// Primary key columns; empty: the table is keyed by its `rowid`.
    pub key: Vec<String>,
    /// Length of its `CREATE TABLE` (a change means: rewrite the triggers).
    pub sql_length: i64,
}

/// What this process last wrote per database: the tables and their keys. Rewritten when the
/// schema or the set of triggers differs.
static WRITTEN: LazyLock<Mutex<HashMap<Uuid, Vec<Table>>>> = LazyLock::new(Default::default);

fn written() -> std::sync::MutexGuard<'static, HashMap<Uuid, Vec<Table>>> {
    WRITTEN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rows(result: Option<&Value>) -> Vec<Vec<Value>> {
    result
        .and_then(|r| r["rows"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| row.as_array().cloned())
        .collect()
}

fn columns(result: Option<&Value>) -> Vec<String> {
    result
        .and_then(|r| r["columns"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str().map(str::to_owned))
        .collect()
}

/// `name` as an SQL identifier.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `text` as an SQL string literal.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Tables the stream never captures: SQLite's own, opngw's and Cloudflare D1's internal ones.
fn internal(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("sqlite_") || lower.starts_with("opngw_") || lower.starts_with("_cf_")
}

/// The JSON array of a row's key (`alias` is `NEW` or `OLD`); blobs as `{"blob_hex"}`.
fn key_array(alias: &str, key: &[String]) -> String {
    if key.is_empty() {
        return format!("json_array({alias}.rowid)");
    }
    let values: Vec<String> = key
        .iter()
        .map(|k| {
            let c = format!("{alias}.{}", quoted(k));
            format!("iif(typeof({c}) = 'blob', json_object('blob_hex', hex({c})), {c})")
        })
        .collect();
    format!("json_array({})", values.join(", "))
}

/// The three triggers of a table.
#[must_use]
pub fn triggers(table: &Table) -> [String; 3] {
    let now = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";
    let name = literal(&table.name);
    let on = quoted(&table.name);
    let trigger = |op: &str| quoted(&format!("{PREFIX}{}_{op}", table.name));
    [
        format!(
            "CREATE TRIGGER {} AFTER INSERT ON {on} FOR EACH ROW BEGIN INSERT INTO opngw_changes (at, tbl, op, pk) VALUES ({now}, {name}, 'INSERT', {}); END",
            trigger("insert"),
            key_array("NEW", &table.key)
        ),
        format!(
            "CREATE TRIGGER {} AFTER UPDATE ON {on} FOR EACH ROW BEGIN INSERT INTO opngw_changes (at, tbl, op, pk, old_pk) VALUES ({now}, {name}, 'UPDATE', {}, {}); END",
            trigger("update"),
            key_array("NEW", &table.key),
            key_array("OLD", &table.key)
        ),
        format!(
            "CREATE TRIGGER {} AFTER DELETE ON {on} FOR EACH ROW BEGIN INSERT INTO opngw_changes (at, tbl, op, pk) VALUES ({now}, {name}, 'DELETE', {}); END",
            trigger("delete"),
            key_array("OLD", &table.key)
        ),
    ]
}

fn trigger_names(table: &str) -> [String; 3] {
    ["insert", "update", "delete"].map(|op| format!("{PREFIX}{table}_{op}"))
}

fn statement(sql: impl Into<String>, params: Value) -> Value {
    let mut out = json!({ "sql": sql.into() });
    out["params"] = params;
    out
}

fn parse_tables(result: Option<&Value>) -> Vec<Table> {
    rows(result)
        .into_iter()
        .filter_map(|row| {
            let name = row.first()?.as_str()?.to_owned();
            let key: Vec<String> = row
                .get(3)
                .and_then(Value::as_str)
                .and_then(|k| serde_json::from_str(k).ok())
                .unwrap_or_default();
            Some(Table {
                name,
                key,
                sql_length: row.get(2).and_then(Value::as_i64).unwrap_or_default(),
            })
        })
        .collect()
}

/// The tables of the schema, without changing anything (for the API).
///
/// # Errors
///
/// The database node failed.
pub async fn tables(state: &AppState, database: Uuid) -> Result<Vec<Table>, String> {
    let results =
        crate::queues::query(state, database, &SCHEMA, vec![statement(TABLES, json!([]))]).await?;
    Ok(parse_tables(results.first()))
}

/// Keeps the triggers current: the captured tables of the schema (`captures` decides) get theirs,
/// triggers of tables no longer captured go. Returns the tables of the schema.
///
/// # Errors
///
/// The database node failed.
pub async fn prepare(
    state: &AppState,
    database: Uuid,
    captures: Captures<'_>,
) -> Result<Vec<Table>, String> {
    let results = crate::queues::query(
        state,
        database,
        &SCHEMA,
        vec![statement(TABLES, json!([])), statement(TRIGGERS, json!([]))],
    )
    .await?;
    let tables = parse_tables(results.first());
    let chosen: Vec<Table> = tables
        .iter()
        .filter(|t| !internal(&t.name) && captures(&t.name))
        .cloned()
        .collect();
    let existing: Vec<String> = rows(results.get(1))
        .into_iter()
        .filter_map(|row| row.first()?.as_str().map(str::to_owned))
        .collect();
    let mut expected: Vec<String> = chosen.iter().flat_map(|t| trigger_names(&t.name)).collect();
    expected.sort();
    let current = written().get(&database) == Some(&chosen);
    if current && existing == expected {
        return Ok(tables);
    }
    let mut statements: Vec<Value> = existing
        .iter()
        .map(|name| {
            statement(
                format!("DROP TRIGGER IF EXISTS {}", quoted(name)),
                json!([]),
            )
        })
        .collect();
    for table in &chosen {
        statements.extend(triggers(table).map(|sql| statement(sql, json!([]))));
    }
    crate::queues::query(state, database, &SCHEMA, statements).await?;
    written().insert(database, chosen);
    Ok(tables)
}

/// Removes the triggers and the log (the stream was turned off).
///
/// # Errors
///
/// The database node failed.
pub async fn stop(state: &AppState, database: Uuid) -> Result<(), String> {
    let results = crate::queues::query(
        state,
        database,
        &SCHEMA,
        vec![statement(TRIGGERS, json!([]))],
    )
    .await?;
    let mut statements: Vec<Value> = rows(results.first())
        .into_iter()
        .filter_map(|row| row.first()?.as_str().map(str::to_owned))
        .map(|name| {
            statement(
                format!("DROP TRIGGER IF EXISTS {}", quoted(&name)),
                json!([]),
            )
        })
        .collect();
    statements.push(statement("DROP TABLE IF EXISTS opngw_changes", json!([])));
    crate::queues::query(state, database, &[], statements).await?;
    written().remove(&database);
    Ok(())
}

/// A cursor: the log's sequence number in 16 hex digits.
#[must_use]
pub fn cursor(seq: i64) -> String {
    format!("{:016x}", seq.max(0))
}

/// The sequence number of a cursor.
#[must_use]
pub fn parse_cursor(cursor: &str) -> Option<i64> {
    (cursor.len() == 16)
        .then(|| i64::from_str_radix(cursor, 16).ok())
        .flatten()
}

/// A key value as the trigger wrote it, as the event shows it (blobs as `{"blob": "<base64>"}`).
fn key_value(value: &Value) -> Value {
    match value.get("blob_hex").and_then(Value::as_str) {
        Some(hex) => {
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
                .collect();
            json!({ "blob": base64::engine::general_purpose::STANDARD.encode(bytes) })
        }
        None => safe_integer(value.clone()),
    }
}

/// A comparable form of a key value, as the trigger wrote it or as the query API returns it.
fn key_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Null => "\0null".into(),
        other => match other.get("blob").and_then(Value::as_str) {
            Some(b64) => format!("\0blob:{b64}"),
            None => match other.get("blob_hex").and_then(Value::as_str) {
                Some(hex) => {
                    let bytes: Vec<u8> = (0..hex.len() / 2)
                        .filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
                        .collect();
                    format!(
                        "\0blob:{}",
                        base64::engine::general_purpose::STANDARD.encode(bytes)
                    )
                }
                None => other.to_string(),
            },
        },
    }
}

fn key_object(table: Option<&Table>, values: &[Value]) -> Option<Map<String, Value>> {
    let names: Vec<String> = match table {
        Some(t) if !t.key.is_empty() => t.key.clone(),
        Some(_) if values.len() == 1 => vec!["rowid".to_owned()],
        _ => return None,
    };
    (names.len() == values.len()).then(|| {
        names
            .into_iter()
            .zip(values.iter().map(key_value))
            .collect()
    })
}

/// The statement that reads the current rows of `table` whose keys are in `?1` (a JSON array of
/// key arrays), with the key columns first.
fn lookup_sql(table: &Table) -> String {
    let from = quoted(&table.name);
    if table.key.is_empty() {
        return format!(
            "SELECT rowid, * FROM {from} WHERE rowid IN (SELECT value ->> 0 FROM json_each(?1))"
        );
    }
    let keys: Vec<String> = table.key.iter().map(|k| quoted(k)).collect();
    let picks: Vec<String> = (0..keys.len()).map(|i| format!("value ->> {i}")).collect();
    let target = if keys.len() == 1 {
        keys[0].clone()
    } else {
        format!("({})", keys.join(", "))
    };
    format!(
        "SELECT {}, * FROM {from} WHERE {target} IN (SELECT {} FROM json_each(?1))",
        keys.join(", "),
        picks.join(", ")
    )
}

/// A row of the change log.
struct Logged {
    seq: i64,
    at: i64,
    table: String,
    kind: ChangeType,
    key: Vec<Value>,
    old_key: Vec<Value>,
}

/// Reads the source: its stats and up to `limit` events after `after`, of the tables `captures`
/// accepts, with their rows as they are now.
///
/// # Errors
///
/// The database node failed, or the cursor is not one of this engine.
#[allow(clippy::too_many_lines)] // the log, the rows by table, the events: one request each
pub async fn read(
    state: &AppState,
    database: Uuid,
    (resource, after, limit): (&str, Option<&str>, usize),
    (tables, captures): (&[Table], Captures<'_>),
) -> Result<Batch, String> {
    let after = match after {
        Some(c) => parse_cursor(c).ok_or("the cursor is not a SQLite cursor")?,
        None => 0,
    };
    let results = crate::queues::query(
        state,
        database,
        &SCHEMA,
        vec![
            statement(
                "SELECT count(*), min(at), max(seq), min(seq) FROM opngw_changes",
                json!([]),
            ),
            statement(
                "SELECT seq, at, tbl, op, pk, old_pk FROM opngw_changes WHERE seq > ?1 ORDER BY seq LIMIT ?2",
                json!([after, limit]),
            ),
        ],
    )
    .await?;
    let mut batch = Batch::default();
    if let Some(stats) = rows(results.first()).first() {
        batch.pending = stats.first().and_then(Value::as_u64).unwrap_or(0);
        batch.oldest_ms = stats.get(1).and_then(Value::as_i64);
        batch.newest = stats.get(2).and_then(Value::as_i64).map(cursor);
        batch.oldest = stats.get(3).and_then(Value::as_i64).map(cursor);
    }
    let by_name: BTreeMap<&str, &Table> = tables.iter().map(|t| (t.name.as_str(), t)).collect();
    let parse_key = |v: Option<&Value>| -> Vec<Value> {
        v.and_then(Value::as_str)
            .and_then(|k| serde_json::from_str(k).ok())
            .unwrap_or_default()
    };
    let mut logged = Vec::new();
    for row in rows(results.get(1)) {
        let Some(seq) = row.first().and_then(Value::as_i64) else {
            continue;
        };
        batch.last = Some(cursor(seq));
        let table = row.get(2).and_then(Value::as_str).unwrap_or_default();
        let kind = match row.get(3).and_then(Value::as_str) {
            Some("INSERT") => ChangeType::Insert,
            Some("UPDATE") => ChangeType::Update,
            Some("DELETE") => ChangeType::Delete,
            _ => continue,
        };
        if internal(table) || !captures(table) {
            continue;
        }
        logged.push(Logged {
            seq,
            at: row.get(1).and_then(Value::as_i64).unwrap_or_default(),
            table: table.to_owned(),
            kind,
            key: parse_key(row.get(4)),
            old_key: parse_key(row.get(5)),
        });
    }
    // The rows as they are now, one statement per table, in one request.
    let mut wanted: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for l in logged.iter().filter(|l| l.kind != ChangeType::Delete) {
        if by_name.contains_key(l.table.as_str()) {
            wanted
                .entry(l.table.as_str())
                .or_default()
                .push(Value::from(l.key.clone()));
        }
    }
    let mut current: HashMap<(String, Vec<String>), Map<String, Value>> = HashMap::new();
    if !wanted.is_empty() {
        let order: Vec<&str> = wanted.keys().copied().collect();
        let statements = order
            .iter()
            .map(|name| {
                statement(
                    lookup_sql(by_name[name]),
                    json!([Value::from(wanted[name].clone()).to_string()]),
                )
            })
            .collect();
        // A table dropped since the schema was read fails the request: the events then carry no row.
        if let Ok(found) = crate::queues::query(state, database, &SCHEMA, statements).await {
            for (name, result) in order.iter().zip(&found) {
                let table = by_name[name];
                let width = table.key.len().max(1);
                let names = columns(Some(result));
                for row in rows(Some(result)) {
                    let key: Vec<String> = row.iter().take(width).map(key_text).collect();
                    let record: Map<String, Value> = names
                        .iter()
                        .skip(width)
                        .cloned()
                        .zip(row.into_iter().skip(width).map(safe_integer))
                        .collect();
                    current.insert(((*name).to_owned(), key), record);
                }
            }
        }
    }
    for l in logged {
        let table = by_name.get(l.table.as_str()).copied();
        let key_texts: Vec<String> = l.key.iter().map(key_text).collect();
        let record = (l.kind != ChangeType::Delete)
            .then(|| current.get(&(l.table.clone(), key_texts)).cloned())
            .flatten();
        let key = key_object(table, &l.key);
        let old_record = match l.kind {
            ChangeType::Update => key_object(table, &l.old_key),
            ChangeType::Delete => key.clone(),
            ChangeType::Insert | ChangeType::Truncate => None,
        };
        batch.events.push(event(
            (resource, "sqlite", &cursor(l.seq)),
            (l.kind, "main", &l.table),
            l.at,
            (key, record, old_record),
        ));
    }
    Ok(batch)
}

/// Deletes the events up to `through` and those written before `older_than_ms`.
///
/// # Errors
///
/// The database node failed.
pub async fn trim(
    state: &AppState,
    database: Uuid,
    through: Option<&str>,
    older_than_ms: i64,
) -> Result<(), String> {
    let through = through.and_then(parse_cursor).unwrap_or(0);
    crate::queues::query(
        state,
        database,
        &SCHEMA,
        vec![statement(
            "DELETE FROM opngw_changes WHERE seq <= ?1 OR at < ?2",
            json!([through, older_than_ms]),
        )],
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(name: &str, key: &[&str]) -> Table {
        Table {
            name: name.into(),
            key: key.iter().map(|k| (*k).to_owned()).collect(),
            sql_length: 10,
        }
    }

    #[test]
    fn triggers_name_only_key_columns() {
        let [insert, update, delete] = triggers(&table("or\"ders", &["id"]));
        assert!(insert.starts_with(
            "CREATE TRIGGER \"opngw_changes_or\"\"ders_insert\" AFTER INSERT ON \"or\"\"ders\""
        ));
        assert!(
            insert.contains("'or\"ders', 'INSERT', json_array(iif(typeof(NEW.\"id\") = 'blob'")
        );
        assert!(update.contains("'UPDATE', json_array(iif(typeof(NEW.\"id\")"));
        assert!(update.contains("json_array(iif(typeof(OLD.\"id\")"));
        assert!(delete.contains("'DELETE', json_array(iif(typeof(OLD.\"id\")"));
        let [insert, ..] = triggers(&table("it's", &[]));
        assert!(insert.contains("'it''s', 'INSERT', json_array(NEW.rowid)"));
    }

    #[test]
    fn lookups_use_the_key() {
        assert_eq!(
            lookup_sql(&table("t", &["id"])),
            "SELECT \"id\", * FROM \"t\" WHERE \"id\" IN (SELECT value ->> 0 FROM json_each(?1))"
        );
        assert_eq!(
            lookup_sql(&table("t", &["a", "b"])),
            "SELECT \"a\", \"b\", * FROM \"t\" WHERE (\"a\", \"b\") IN (SELECT value ->> 0, value ->> 1 FROM json_each(?1))"
        );
        assert!(
            lookup_sql(&table("t", &[])).starts_with("SELECT rowid, * FROM \"t\" WHERE rowid IN")
        );
    }

    #[test]
    fn keys_and_cursors() {
        assert_eq!(cursor(66), "0000000000000042");
        assert_eq!(parse_cursor("0000000000000042"), Some(66));
        assert_eq!(parse_cursor("42"), None);
        let t = table("t", &["id", "tag"]);
        assert_eq!(
            Value::Object(
                key_object(Some(&t), &[json!(1), json!({ "blob_hex": "0102" })]).unwrap()
            ),
            json!({ "id": 1, "tag": { "blob": "AQI=" } })
        );
        assert_eq!(
            Value::Object(
                key_object(Some(&table("t", &[])), &[json!(9_007_199_254_740_993_i64)]).unwrap()
            ),
            json!({ "rowid": "9007199254740993" })
        );
        assert_eq!(
            key_text(&json!({ "blob_hex": "0102" })),
            key_text(&json!({ "blob": "AQI=" }))
        );
        assert_eq!(key_text(&json!(7)), "7");
        assert!(internal("sqlite_sequence") && internal("_cf_KV") && internal("opngw_changes"));
        assert!(!internal("orders"));
    }
}
