//! A pipeline's SQL over one batch on SQLite (ADR-0159 §3), and the tokenizer the SQL API shares.
//!
//! The batch is a temporary in-memory table named after the stream; its column types carry the
//! field's index (`"INTEGER f3"`), so output columns that are stream columns keep their type.
//! The statement must be one read-only statement; `ATTACH` is impossible and a progress handler
//! stops it at its deadline.

use std::time::{Duration, Instant};

use base64::Engine as _;
use rusqlite::types::Value as Sql;
use rusqlite::{Connection, limits::Limit};
use serde_json::{Map, Value};

use super::schema::{self, Field};

/// How long one statement may run.
pub const DEADLINE: Duration = Duration::from_secs(30);
/// Most output rows of one batch.
pub const MAX_ROWS: usize = 5_000_000;

/// A token of SQL text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// A bare word (keyword or identifier).
    Word(String),
    /// A quoted identifier, unquoted.
    Quoted(String),
    /// A string literal.
    Text,
    /// Any other character.
    Punct(char),
}

/// Tokens with their byte offsets; comments and white space are skipped.
#[must_use]
pub fn tokens(sql: &str) -> Vec<(usize, Token)> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let start = i;
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if matches!(c, b'\'' | b'"' | b'`' | b'[') {
            let close = if c == b'[' { b']' } else { c };
            let mut text = Vec::new();
            i += 1;
            while i < bytes.len() {
                if bytes[i] == close {
                    if close != b']' && bytes.get(i + 1) == Some(&close) {
                        text.push(close);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                text.push(bytes[i]);
                i += 1;
            }
            out.push((
                start,
                if c == b'\'' {
                    Token::Text
                } else {
                    Token::Quoted(String::from_utf8_lossy(&text).into_owned())
                },
            ));
        } else if c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80 {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] >= 0x80)
            {
                i += 1;
            }
            out.push((start, Token::Word(sql[start..i].to_owned())));
        } else {
            let ch = sql[i..].chars().next().unwrap_or('?');
            i += ch.len_utf8();
            out.push((start, Token::Punct(ch)));
        }
    }
    out
}

/// The identifier a token names, if it is one.
#[must_use]
pub fn ident(token: &Token) -> Option<&str> {
    match token {
        Token::Word(w) | Token::Quoted(w) => Some(w),
        _ => None,
    }
}

fn is_word(token: Option<&(usize, Token)>, word: &str) -> bool {
    matches!(token, Some((_, Token::Word(w))) if w.eq_ignore_ascii_case(word))
}

/// A pipeline's SQL taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The sink it inserts into.
    pub sink: String,
    /// The `SELECT` (or `WITH …`) part.
    pub select: String,
    /// The names after `FROM` and `JOIN`.
    pub sources: Vec<String>,
}

/// Takes `INSERT INTO <sink> SELECT …` apart.
///
/// # Errors
///
/// The text has another form.
pub fn parse(sql: &str) -> Result<Statement, String> {
    let sql = sql.trim().trim_end_matches(';').trim_end();
    let toks = tokens(sql);
    let form = || "a pipeline's SQL is INSERT INTO <sink> SELECT … FROM <stream> …".to_owned();
    if !is_word(toks.first(), "INSERT") || !is_word(toks.get(1), "INTO") {
        return Err(form());
    }
    let sink = toks
        .get(2)
        .and_then(|(_, t)| ident(t))
        .ok_or_else(form)?
        .to_owned();
    let Some((start, _)) = toks
        .get(3)
        .filter(|_| is_word(toks.get(3), "SELECT") || is_word(toks.get(3), "WITH"))
    else {
        return Err(form());
    };
    let mut sources = Vec::new();
    for (i, (_, token)) in toks.iter().enumerate() {
        if let Token::Word(w) = token
            && (w.eq_ignore_ascii_case("FROM") || w.eq_ignore_ascii_case("JOIN"))
            && let Some(name) = toks.get(i + 1).and_then(|(_, t)| ident(t))
            && !matches!(toks.get(i + 2), Some((_, Token::Punct('.'))))
            && !sources.iter().any(|s: &String| s == name)
        {
            sources.push(name.to_owned());
        }
    }
    Ok(Statement {
        sink,
        select: sql[*start..].to_owned(),
        sources,
    })
}

/// Double-quotes an identifier for SQLite.
#[must_use]
pub fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// An in-memory database with the guards of ADR-0159 §3: no `ATTACH` beyond `attached` ones
/// made before, a deadline.
///
/// # Errors
///
/// SQLite could not open one.
pub fn connection(attach: &[&str], deadline: Duration) -> Result<Connection, String> {
    let mut conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    for schema in attach {
        conn.execute(&format!("ATTACH ':memory:' AS {}", quote(schema)), [])
            .map_err(|e| e.to_string())?;
    }
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|e| e.to_string())?;
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 64 * 1024 * 1024);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024);
    conn.pragma_update(None, "case_sensitive_like", true)
        .map_err(|e| e.to_string())?;
    let until = Instant::now() + deadline;
    conn.progress_handler(10_000, Some(move || Instant::now() > until))
        .map_err(|e| e.to_string())?;
    Ok(conn)
}

/// Creates `<schema>.<table>` with the fields' columns and loads canonical rows into it.
///
/// # Errors
///
/// SQLite refused.
pub fn load(
    conn: &Connection,
    schema: Option<&str>,
    table: &str,
    fields: &[Field],
    rows: &[Map<String, Value>],
) -> Result<(), String> {
    load_at(conn, schema, table, fields, 0, rows)
}

/// [`load`] with column types whose field indexes start at `offset` (several tables loaded
/// into one database: their fields counted in load order).
///
/// # Errors
///
/// SQLite refused.
pub fn load_at(
    conn: &Connection,
    schema: Option<&str>,
    table: &str,
    fields: &[Field],
    offset: usize,
    rows: &[Map<String, Value>],
) -> Result<(), String> {
    let name = schema.map_or_else(
        || quote(table),
        |s| format!("{}.{}", quote(s), quote(table)),
    );
    let columns: Vec<String> = fields
        .iter()
        .enumerate()
        .map(|(i, f)| format!("{} {}", quote(f.name()), schema::decltype(f, offset + i)))
        .collect();
    conn.execute(&format!("CREATE TABLE {name} ({})", columns.join(", ")), [])
        .map_err(|e| e.to_string())?;
    insert(conn, schema, table, fields, rows)
}

/// Inserts canonical rows into a table [`load`] created.
///
/// # Errors
///
/// SQLite refused.
pub fn insert(
    conn: &Connection,
    schema: Option<&str>,
    table: &str,
    fields: &[Field],
    rows: &[Map<String, Value>],
) -> Result<(), String> {
    let name = schema.map_or_else(
        || quote(table),
        |s| format!("{}.{}", quote(s), quote(table)),
    );
    if fields.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; fields.len()].join(", ");
    conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
    {
        let mut insert = conn
            .prepare(&format!("INSERT INTO {name} VALUES ({marks})"))
            .map_err(|e| e.to_string())?;
        for row in rows {
            let values: Vec<Sql> = fields
                .iter()
                .map(|f| to_sql(f, row.get(f.name()).unwrap_or(&Value::Null)))
                .collect();
            insert
                .execute(rusqlite::params_from_iter(values))
                .map_err(|e| e.to_string())?;
        }
    }
    conn.execute_batch("COMMIT").map_err(|e| e.to_string())
}

/// A canonical value as SQLite stores it.
#[must_use]
pub fn to_sql(field: &Field, value: &Value) -> Sql {
    match (field.kind(), value) {
        (_, Value::Null) => Sql::Null,
        ("binary", Value::String(s)) => base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_or(Sql::Null, Sql::Blob),
        ("json" | "list" | "struct", v) => Sql::Text(v.to_string()),
        (_, Value::Number(n)) => n
            .as_i64()
            .map_or_else(|| Sql::Real(n.as_f64().unwrap_or(0.0)), Sql::Integer),
        (_, Value::String(s)) => Sql::Text(s.clone()),
        (_, Value::Bool(b)) => Sql::Integer(i64::from(*b)),
        (_, v) => Sql::Text(v.to_string()),
    }
}

/// A SQLite value as a canonical value of `field` (or its natural JSON when `None`).
#[must_use]
pub fn from_sql(field: Option<&Field>, value: Sql) -> Value {
    let kind = field.map_or("", Field::kind);
    match value {
        Sql::Null => Value::Null,
        Sql::Integer(i) if kind == "bool" => Value::Bool(i != 0),
        Sql::Integer(i) => Value::from(i),
        Sql::Real(f) => serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number),
        Sql::Text(t) if matches!(kind, "json" | "list" | "struct") => {
            serde_json::from_str(&t).unwrap_or(Value::String(t))
        }
        Sql::Text(t) => Value::String(t),
        Sql::Blob(b) => Value::from(base64::engine::general_purpose::STANDARD.encode(b)),
    }
}

/// A statement's result columns: name and, when it is a loaded column, its field.
pub type Columns = Vec<(String, Option<Field>)>;

/// Prepares a read-only statement and names its columns; `sources` are the loaded tables'
/// fields in the order their indexes count (one table: its fields).
///
/// # Errors
///
/// SQLite's message, or the statement writes.
pub fn columns(conn: &Connection, sql: &str, sources: &[Field]) -> Result<Columns, String> {
    let stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    if !stmt.readonly() {
        return Err("the statement must only read".into());
    }
    Ok(stmt
        .columns()
        .map(|c| {
            let field = c
                .decl_type()
                .and_then(schema::index_of)
                .and_then(|i| sources.get(i))
                .map(|f| {
                    let mut f = f.clone();
                    f.name = Some(c.name().to_owned());
                    f.required = false;
                    f
                });
            (c.name().to_owned(), field)
        })
        .collect())
}

/// Runs a read-only statement; at most `max` rows (`Err` beyond).
///
/// # Errors
///
/// SQLite's message, the deadline or too many rows.
pub fn rows(
    conn: &Connection,
    sql: &str,
    width: usize,
    max: usize,
) -> Result<Vec<Vec<Sql>>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    if !stmt.readonly() {
        return Err("the statement must only read".into());
    }
    let mut rows = stmt.query([]).map_err(|e| interrupted(&e))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|e| interrupted(&e))? {
        if out.len() == max {
            return Err(format!("the statement answers more than {max} rows"));
        }
        let mut values = Vec::with_capacity(width);
        for i in 0..width {
            values.push(row.get::<_, Sql>(i).map_err(|e| e.to_string())?);
        }
        out.push(values);
    }
    Ok(out)
}

fn interrupted(e: &rusqlite::Error) -> String {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) {
        "the statement ran longer than its deadline".into()
    } else {
        e.to_string()
    }
}

/// The type a computed column takes: its first non-null value's.
fn inferred(name: &str, rows: &[Vec<Sql>], index: usize) -> Field {
    let kind = rows
        .iter()
        .find_map(|r| match &r[index] {
            Sql::Null => None,
            Sql::Integer(_) => Some("int64"),
            Sql::Real(_) => Some("float64"),
            Sql::Text(_) => Some("string"),
            Sql::Blob(_) => Some("binary"),
        })
        .unwrap_or("string");
    Field::new(name, kind)
}

/// What a pipeline writes for one batch.
#[derive(Debug, Clone, PartialEq)]
pub struct Output {
    pub fields: Vec<Field>,
    pub rows: Vec<Map<String, Value>>,
    /// Rows the sink's schema refused.
    pub dropped: usize,
}

/// Checks a pipeline's `SELECT` against the stream's columns; returns the output columns.
///
/// # Errors
///
/// SQLite's message.
pub fn validate(stream: &str, fields: &[Field], select: &str) -> Result<Columns, String> {
    let conn = connection(&[], DEADLINE)?;
    load(&conn, None, stream, fields, &[])?;
    columns(&conn, select, fields)
}

/// Runs a pipeline's `SELECT` over a batch of canonical records.
///
/// # Errors
///
/// SQLite's message, the deadline or too many rows.
pub fn run(
    stream: &str,
    fields: &[Field],
    records: &[Map<String, Value>],
    select: &str,
    sink: Option<&[Field]>,
) -> Result<Output, String> {
    let conn = connection(&[], DEADLINE)?;
    load(&conn, None, stream, fields, records)?;
    let columns = columns(&conn, select, fields)?;
    let rows = rows(&conn, select, columns.len(), MAX_ROWS)?;
    let mut dropped = 0;
    let (fields, rows) = if let Some(sink) = sink {
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let object: Map<String, Value> = columns
                .iter()
                .zip(row)
                .map(|((name, field), v)| (name.clone(), from_sql(field.as_ref(), v)))
                .collect();
            match schema::record(sink, &Value::Object(object), false) {
                Ok(r) => out.push(r),
                Err(_) => dropped += 1,
            }
        }
        (sink.to_vec(), out)
    } else {
        let fields: Vec<Field> = columns
            .iter()
            .enumerate()
            .map(|(i, (name, field))| field.clone().unwrap_or_else(|| inferred(name, &rows, i)))
            .collect();
        let out = rows
            .into_iter()
            .map(|row| {
                fields
                    .iter()
                    .zip(row)
                    .map(|(f, v)| (f.name().to_owned(), from_sql(Some(f), v)))
                    .collect()
            })
            .collect();
        (fields, out)
    };
    Ok(Output {
        fields,
        rows,
        dropped,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn fields() -> Vec<Field> {
        serde_json::from_value(json!([
            { "name": "id", "type": "int64" },
            { "name": "ok", "type": "bool" },
            { "name": "tags", "type": "list", "items": { "type": "string" } },
            { "name": "raw", "type": "binary" }
        ]))
        .unwrap()
    }

    fn records() -> Vec<Map<String, Value>> {
        [
            json!({ "id": 1, "ok": true, "tags": ["a"], "raw": "AQ==" }),
            json!({ "id": 2, "ok": false, "tags": [], "raw": null }),
        ]
        .into_iter()
        .map(|v| v.as_object().unwrap().clone())
        .collect()
    }

    #[test]
    fn statements_are_taken_apart() {
        let s = parse("insert into \"out\" SELECT * FROM events WHERE x = 'FROM y';").unwrap();
        assert_eq!(s.sink, "out");
        assert_eq!(s.select, "SELECT * FROM events WHERE x = 'FROM y'");
        assert_eq!(s.sources, vec!["events"]);
        assert!(parse("SELECT 1").is_err());
        assert!(parse("INSERT INTO s VALUES (1)").is_err());
    }

    #[test]
    fn a_batch_keeps_column_types() {
        let out = run(
            "events",
            &fields(),
            &records(),
            "SELECT * FROM events WHERE ok",
            None,
        )
        .unwrap();
        assert_eq!(out.fields, fields());
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.rows[0]["tags"], json!(["a"]));
        assert_eq!(out.rows[0]["ok"], json!(true));
        assert_eq!(out.rows[0]["raw"], json!("AQ=="));
        let out = run(
            "events",
            &fields(),
            &records(),
            "SELECT id AS n, id * 1.5 AS x, upper('a') AS u FROM events ORDER BY id",
            None,
        )
        .unwrap();
        let kinds: Vec<&str> = out.fields.iter().map(Field::kind).collect();
        assert_eq!(kinds, ["int64", "float64", "string"]);
        assert_eq!(out.fields[0].name(), "n");
    }

    #[test]
    fn a_sink_schema_drops_rows_that_do_not_fit() {
        let sink: Vec<Field> =
            serde_json::from_value(json!([{ "name": "raw", "type": "binary", "required": true }]))
                .unwrap();
        let out = run(
            "events",
            &fields(),
            &records(),
            "SELECT raw FROM events",
            Some(&sink),
        )
        .unwrap();
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.dropped, 1);
    }

    #[test]
    fn statements_only_read() {
        assert!(validate("events", &fields(), "DELETE FROM events").is_err());
        assert!(validate("events", &fields(), "SELECT 1; SELECT 2").is_err());
        let attach = connection(&[], DEADLINE).unwrap();
        assert!(rows(&attach, "ATTACH ':memory:' AS x", 0, 10).is_err());
        assert!(validate("events", &fields(), "SELECT nope FROM events").is_err());
        let conn = connection(&[], Duration::from_millis(50)).unwrap();
        let slow = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) \
                    SELECT count(*) FROM c";
        assert!(rows(&conn, slow, 1, 10).unwrap_err().contains("deadline"));
    }
}
