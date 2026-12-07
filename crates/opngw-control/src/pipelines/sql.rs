//! SQL over a catalog's tables (ADR-0159 §6, R2 SQL): `SHOW`, `DESCRIBE` and read-only
//! `SELECT`s. The tables a `SELECT` names (`<namespace>.<table>`) are read from their Parquet data
//! files into an in-memory SQLite database, one attached schema per namespace.

use std::sync::Arc;

use arrow_array::cast::AsArray;
use arrow_array::types::{
    Decimal128Type, Float32Type, Float64Type, Int8Type, Int16Type, Int32Type, Int64Type,
    TimestampMicrosecondType, TimestampMillisecondType, TimestampNanosecondType,
    TimestampSecondType, UInt8Type, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{Array, ArrayRef, RecordBatch};
use arrow_schema::{DataType, TimeUnit};
use base64::Engine as _;
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde_json::{Map, Value, json};

use super::batch::{self, Token};
use super::catalog::{self, CatalogError, Ctx, SEPARATOR};
use super::iceberg;
use super::schema::{self, Field};

/// Rows a query answers without its own `LIMIT`.
pub const DEFAULT_LIMIT: usize = 500;
/// Most rows a query answers.
pub const MAX_LIMIT: usize = 10_000;
/// Most bytes of data files one query reads (they and their rows are held in memory).
pub const MAX_SCAN_BYTES: i64 = 256 << 20;
/// Most rows of data files one query reads.
pub const MAX_SCAN_ROWS: i64 = 2_000_000;

/// What a statement asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// `SHOW DATABASES`, `SHOW NAMESPACES`, `SHOW SCHEMAS`.
    Namespaces,
    /// `SHOW TABLES [IN|FROM <namespace>]`.
    Tables(Option<String>),
    /// `DESCRIBE <namespace>.<table>`.
    Describe(String, String),
    /// A read-only `SELECT` (or `WITH …`) over the tables it names.
    Select {
        sql: String,
        tables: Vec<(String, String)>,
        limited: bool,
    },
}

fn word(t: Option<&(usize, Token)>, w: &str) -> bool {
    matches!(t, Some((_, Token::Word(x))) if x.eq_ignore_ascii_case(w))
}

fn punct(t: Option<&(usize, Token)>, c: char) -> bool {
    matches!(t, Some((_, Token::Punct(x))) if *x == c)
}

/// A dotted name from token `i` on: its parts and the index after it.
fn dotted(toks: &[(usize, Token)], mut i: usize) -> Option<(Vec<String>, usize)> {
    let mut parts = vec![batch::ident(&toks.get(i)?.1)?.to_owned()];
    i += 1;
    while punct(toks.get(i), '.') {
        parts.push(batch::ident(&toks.get(i + 1)?.1)?.to_owned());
        i += 2;
    }
    Some((parts, i))
}

/// Takes a statement apart.
///
/// # Errors
///
/// It is none of the forms above.
pub fn classify(sql: &str) -> Result<Query, String> {
    let sql = sql.trim().trim_end_matches(';').trim_end();
    let toks = batch::tokens(sql);
    if word(toks.first(), "SHOW") {
        if ["DATABASES", "NAMESPACES", "SCHEMAS"]
            .iter()
            .any(|w| word(toks.get(1), w))
            && toks.len() == 2
        {
            return Ok(Query::Namespaces);
        }
        if word(toks.get(1), "TABLES") {
            if toks.len() == 2 {
                return Ok(Query::Tables(None));
            }
            if (word(toks.get(2), "IN") || word(toks.get(2), "FROM"))
                && let Some((parts, end)) = dotted(&toks, 3)
                && end == toks.len()
            {
                return Ok(Query::Tables(Some(parts.join(&SEPARATOR.to_string()))));
            }
        }
        return Err("SHOW knows DATABASES, NAMESPACES and TABLES [IN <namespace>]".into());
    }
    if word(toks.first(), "DESCRIBE") || word(toks.first(), "DESC") {
        let start = usize::from(word(toks.get(1), "TABLE")) + 1;
        if let Some((mut parts, end)) = dotted(&toks, start)
            && end == toks.len()
            && parts.len() >= 2
        {
            let table = parts.pop().unwrap_or_default();
            return Ok(Query::Describe(parts.join(&SEPARATOR.to_string()), table));
        }
        return Err("DESCRIBE <namespace>.<table>".into());
    }
    if !word(toks.first(), "SELECT") && !word(toks.first(), "WITH") {
        return Err("R2 SQL runs SELECT, SHOW and DESCRIBE statements".into());
    }
    // Tables are `<namespace>.<table>` after FROM, JOIN or a comma of a FROM list.
    let mut tables: Vec<(String, String)> = Vec::new();
    // The depth of the FROM list being read, if any.
    let mut from: Option<usize> = None;
    let mut depth = 0usize;
    let mut limited = false;
    let add = |tables: &mut Vec<(String, String)>, at: usize| {
        if let Some((parts, end)) = dotted(&toks, at)
            && parts.len() == 2
            && !punct(toks.get(end), '(')
        {
            let t = (parts[0].clone(), parts[1].clone());
            if !tables.contains(&t) {
                tables.push(t);
            }
        }
    };
    for (i, (_, token)) in toks.iter().enumerate() {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => {
                depth = depth.saturating_sub(1);
                if from.is_some_and(|d| d > depth) {
                    from = None;
                }
            }
            Token::Punct(',') if from == Some(depth) => add(&mut tables, i + 1),
            Token::Word(w) => match w.to_ascii_uppercase().as_str() {
                "FROM" | "JOIN" => {
                    from = Some(depth);
                    add(&mut tables, i + 1);
                }
                "LIMIT" if depth == 0 => {
                    limited = true;
                    from = None;
                }
                "WHERE" | "GROUP" | "ORDER" | "HAVING" | "LIMIT" | "UNION" | "SELECT"
                | "EXCEPT" | "INTERSECT" | "WINDOW"
                    if from == Some(depth) =>
                {
                    from = None;
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(Query::Select {
        sql: sql.to_owned(),
        tables,
        limited,
    })
}

/// A query's answer in R2 SQL's shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// Column names and types.
    pub schema: Vec<(String, String)>,
    pub rows: Vec<Map<String, Value>>,
    pub files_scanned: usize,
    pub bytes_scanned: i64,
    pub requests: usize,
}

impl Answer {
    fn of(schema: &[(&str, &str)], rows: Vec<Map<String, Value>>) -> Self {
        Self {
            schema: schema
                .iter()
                .map(|(n, t)| ((*n).to_owned(), (*t).to_owned()))
                .collect(),
            rows,
            files_scanned: 0,
            bytes_scanned: 0,
            requests: 0,
        }
    }

    /// The `result` object of the response.
    #[must_use]
    pub fn result(&self, request_id: &str) -> Value {
        json!({
            "request_id": request_id,
            "schema": self.schema.iter().map(|(n, t)| json!({ "name": n, "type": t })).collect::<Vec<_>>(),
            "rows": self.rows,
            "metrics": {
                "r2_requests_count": self.requests,
                "files_scanned": self.files_scanned,
                "bytes_scanned": self.bytes_scanned,
            },
        })
    }
}

/// The type name a column shows (Arrow's).
#[must_use]
pub fn type_name(field: &Field) -> String {
    match field.kind() {
        "bool" => "Boolean".into(),
        "int32" => "Int32".into(),
        "int64" => "Int64".into(),
        "uint32" => "UInt32".into(),
        "uint64" => "UInt64".into(),
        "float32" => "Float32".into(),
        "float64" => "Float64".into(),
        "decimal128" => format!(
            "Decimal128({}, {})",
            field.precision.unwrap_or(38),
            field.scale.unwrap_or(0)
        ),
        "binary" => "Binary".into(),
        "timestamp" => format!(
            "Timestamp({}, Some(\"UTC\"))",
            match field.unit() {
                "second" => "Second",
                "microsecond" => "Microsecond",
                "nanosecond" => "Nanosecond",
                _ => "Millisecond",
            }
        ),
        "list" => "List".into(),
        "struct" => "Struct".into(),
        _ => "Utf8".into(),
    }
}

fn row(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn dots(ns: &str) -> String {
    ns.replace(SEPARATOR, ".")
}

/// Runs a statement against a catalog.
///
/// # Errors
///
/// The statement is invalid, a table is missing or too large, or reading failed.
pub async fn run(ctx: &Ctx, sql: &str) -> Result<Answer, CatalogError> {
    match classify(sql).map_err(CatalogError::Invalid)? {
        Query::Namespaces => {
            let rows = ctx
                .db
                .namespaces(&ctx.catalog.id)
                .await?
                .into_iter()
                .map(|(n, _)| row(&[("namespace", Value::from(dots(&n)))]))
                .collect();
            Ok(Answer::of(&[("namespace", "Utf8")], rows))
        }
        Query::Tables(ns) => {
            let namespaces: Vec<String> = match ns {
                Some(ns) => {
                    if ctx.namespace(&ns).await?.is_none() {
                        return Err(CatalogError::NotFound(
                            "NoSuchNamespaceException",
                            format!("namespace does not exist: {}", dots(&ns)),
                        ));
                    }
                    vec![ns]
                }
                None => ctx
                    .db
                    .namespaces(&ctx.catalog.id)
                    .await?
                    .into_iter()
                    .map(|(n, _)| n)
                    .collect(),
            };
            let mut rows = Vec::new();
            for ns in namespaces {
                for t in ctx.db.tables(&ctx.catalog.id, &ns).await? {
                    rows.push(row(&[
                        ("namespace", Value::from(dots(&ns))),
                        ("table_name", Value::from(t.name)),
                    ]));
                }
            }
            Ok(Answer::of(
                &[("namespace", "Utf8"), ("table_name", "Utf8")],
                rows,
            ))
        }
        Query::Describe(ns, table) => {
            let (_, metadata) = ctx.load(&ns, &table).await?;
            let schema = iceberg::current_schema(&metadata)
                .ok_or_else(|| CatalogError::Invalid("the table has no schema".into()))?;
            let fields = catalog::reading_fields(schema).map_err(CatalogError::Invalid)?;
            let rows = fields
                .iter()
                .map(|f| {
                    row(&[
                        ("column_name", Value::from(f.name())),
                        ("data_type", Value::from(type_name(f))),
                        (
                            "is_nullable",
                            Value::from(if f.required { "NO" } else { "YES" }),
                        ),
                    ])
                })
                .collect();
            Ok(Answer::of(
                &[
                    ("column_name", "Utf8"),
                    ("data_type", "Utf8"),
                    ("is_nullable", "Utf8"),
                ],
                rows,
            ))
        }
        Query::Select {
            sql,
            tables,
            limited,
        } => select(ctx, &sql, &tables, limited).await,
    }
}

/// A table read into memory.
struct Loaded {
    namespace: String,
    name: String,
    fields: Vec<Field>,
    files: Vec<Bytes>,
}

async fn select(
    ctx: &Ctx,
    sql: &str,
    tables: &[(String, String)],
    limited: bool,
) -> Result<Answer, CatalogError> {
    let (mut bytes, mut records, mut requests) = (0i64, 0i64, 0usize);
    let mut loaded = Vec::new();
    for (ns, name) in tables {
        if !super::valid_name(ns) || !super::valid_name(name) {
            return Err(CatalogError::Invalid(format!(
                "{ns}.{name}: namespaces and tables in SQL are SQL identifiers"
            )));
        }
        let (_, metadata) = ctx.load(ns, name).await?;
        requests += 1;
        let schema = iceberg::current_schema(&metadata)
            .ok_or_else(|| CatalogError::Invalid("the table has no schema".into()))?;
        let fields = catalog::reading_fields(schema).map_err(CatalogError::Invalid)?;
        let entries = ctx.data_files(&metadata).await?;
        requests += 1 + entries.len();
        let mut files = Vec::with_capacity(entries.len());
        for e in entries {
            if !e.format.eq_ignore_ascii_case("PARQUET") {
                return Err(CatalogError::Invalid(format!(
                    "{ns}.{name} has {} files; R2 SQL reads Parquet",
                    e.format
                )));
            }
            bytes += e.size;
            records += e.records;
            if bytes > MAX_SCAN_BYTES || records > MAX_SCAN_ROWS {
                return Err(CatalogError::TooLarge(format!(
                    "the query would read more than {MAX_SCAN_BYTES} bytes or {MAX_SCAN_ROWS} rows"
                )));
            }
            files.push(ctx.read(&e.path).await?);
            requests += 1;
        }
        loaded.push(Loaded {
            namespace: ns.clone(),
            name: name.clone(),
            fields,
            files,
        });
    }
    let files_scanned = loaded.iter().map(|l| l.files.len()).sum();
    let sql = sql.to_owned();
    let (schema, rows) = tokio::task::spawn_blocking(move || query(&loaded, &sql, limited))
        .await
        .map_err(|e| CatalogError::Unavailable(e.to_string()))?
        .map_err(CatalogError::Invalid)?;
    Ok(Answer {
        schema,
        rows,
        files_scanned,
        bytes_scanned: bytes,
        requests,
    })
}

type Rows = (Vec<(String, String)>, Vec<Map<String, Value>>);

fn query(loaded: &[Loaded], sql: &str, limited: bool) -> Result<Rows, String> {
    let mut schemas: Vec<&str> = loaded.iter().map(|l| l.namespace.as_str()).collect();
    schemas.sort_unstable();
    schemas.dedup();
    let conn = batch::connection(&schemas, batch::DEADLINE)?;
    let mut sources: Vec<Field> = Vec::new();
    for l in loaded {
        // Column types carry indexes into all loaded tables' fields, in load order.
        let offset = sources.len();
        sources.extend(l.fields.iter().cloned());
        batch::load_at(&conn, Some(&l.namespace), &l.name, &l.fields, offset, &[])?;
        // One file's rows in memory at a time.
        for file in &l.files {
            let rows = read_parquet(file.clone(), &l.fields)?;
            batch::insert(&conn, Some(&l.namespace), &l.name, &l.fields, &rows)?;
        }
    }
    let limit = if limited { MAX_LIMIT } else { DEFAULT_LIMIT };
    let wrapped = format!("SELECT * FROM ({sql}) LIMIT {limit}");
    let columns = batch::columns(&conn, &wrapped, &sources)?;
    let rows = batch::rows(&conn, &wrapped, columns.len(), MAX_LIMIT)?;
    let fields: Vec<Field> = columns
        .iter()
        .enumerate()
        .map(|(i, (name, field))| {
            field.clone().unwrap_or_else(|| {
                let kind = rows
                    .iter()
                    .find_map(|r| match &r[i] {
                        rusqlite::types::Value::Null => None,
                        rusqlite::types::Value::Integer(_) => Some("int64"),
                        rusqlite::types::Value::Real(_) => Some("float64"),
                        rusqlite::types::Value::Text(_) => Some("string"),
                        rusqlite::types::Value::Blob(_) => Some("binary"),
                    })
                    .unwrap_or("string");
                Field::new(name, kind)
            })
        })
        .collect();
    let out = rows
        .into_iter()
        .map(|r| {
            fields
                .iter()
                .zip(r)
                .map(|(f, v)| {
                    let canonical = batch::from_sql(Some(f), v);
                    (
                        f.name().to_owned(),
                        schema::for_json(f, &canonical, false, true),
                    )
                })
                .collect()
        })
        .collect();
    let schema = fields
        .iter()
        .map(|f| (f.name().to_owned(), type_name(f)))
        .collect();
    Ok((schema, out))
}

/// The rows of a Parquet data file as canonical values of `fields` (matched by name; missing
/// columns are null).
///
/// # Errors
///
/// The file is not Parquet.
pub fn read_parquet(file: Bytes, fields: &[Field]) -> Result<Vec<Map<String, Value>>, String> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for batch in reader {
        let batch: RecordBatch = batch.map_err(|e| e.to_string())?;
        let columns: Vec<Option<(ArrayRef, &Field)>> = fields
            .iter()
            .map(|f| batch.column_by_name(f.name()).map(|c| (Arc::clone(c), f)))
            .collect();
        for i in 0..batch.num_rows() {
            let mut row = Map::new();
            for (f, c) in fields.iter().zip(&columns) {
                let v = c
                    .as_ref()
                    .map_or(Value::Null, |(array, f)| value_at(array.as_ref(), i, f));
                row.insert(f.name().to_owned(), v);
            }
            out.push(row);
        }
    }
    Ok(out)
}

/// Nanoseconds per Arrow time unit.
fn nanos(unit: TimeUnit) -> i128 {
    match unit {
        TimeUnit::Second => 1_000_000_000,
        TimeUnit::Millisecond => 1_000_000,
        TimeUnit::Microsecond => 1_000,
        TimeUnit::Nanosecond => 1,
    }
}

fn field_nanos(field: &Field) -> i128 {
    match field.unit() {
        "second" => 1_000_000_000,
        "microsecond" => 1_000,
        "nanosecond" => 1,
        _ => 1_000_000,
    }
}

/// The canonical value of `field` at row `i` of an Arrow array.
#[allow(clippy::too_many_lines)] // one arm per Arrow type
fn value_at(array: &dyn Array, i: usize, field: &Field) -> Value {
    if array.is_null(i) {
        return Value::Null;
    }
    let display = || {
        arrow_cast::display::ArrayFormatter::try_new(
            array,
            &arrow_cast::display::FormatOptions::default(),
        )
        .map_or(Value::Null, |f| Value::from(f.value(i).to_string()))
    };
    match array.data_type() {
        DataType::Boolean => Value::from(array.as_boolean().value(i)),
        DataType::Int8 => Value::from(array.as_primitive::<Int8Type>().value(i)),
        DataType::Int16 => Value::from(array.as_primitive::<Int16Type>().value(i)),
        DataType::Int32 => Value::from(array.as_primitive::<Int32Type>().value(i)),
        DataType::Int64 => Value::from(array.as_primitive::<Int64Type>().value(i)),
        DataType::UInt8 => Value::from(array.as_primitive::<UInt8Type>().value(i)),
        DataType::UInt16 => Value::from(array.as_primitive::<UInt16Type>().value(i)),
        DataType::UInt32 => Value::from(array.as_primitive::<UInt32Type>().value(i)),
        DataType::UInt64 => Value::from(array.as_primitive::<UInt64Type>().value(i)),
        DataType::Float32 => Value::from(f64::from(array.as_primitive::<Float32Type>().value(i))),
        DataType::Float64 => Value::from(array.as_primitive::<Float64Type>().value(i)),
        DataType::Utf8 => Value::from(array.as_string::<i32>().value(i)),
        DataType::LargeUtf8 => Value::from(array.as_string::<i64>().value(i)),
        DataType::Binary => Value::from(
            base64::engine::general_purpose::STANDARD.encode(array.as_binary::<i32>().value(i)),
        ),
        DataType::LargeBinary => Value::from(
            base64::engine::general_purpose::STANDARD.encode(array.as_binary::<i64>().value(i)),
        ),
        DataType::FixedSizeBinary(_) => Value::from(
            base64::engine::general_purpose::STANDARD.encode(array.as_fixed_size_binary().value(i)),
        ),
        DataType::Decimal128(_, scale) => {
            let raw = array.as_primitive::<Decimal128Type>().value(i);
            Value::from(decimal_text(raw, *scale))
        }
        DataType::Timestamp(unit, _) => {
            let raw = match unit {
                TimeUnit::Second => array.as_primitive::<TimestampSecondType>().value(i),
                TimeUnit::Millisecond => array.as_primitive::<TimestampMillisecondType>().value(i),
                TimeUnit::Microsecond => array.as_primitive::<TimestampMicrosecondType>().value(i),
                TimeUnit::Nanosecond => array.as_primitive::<TimestampNanosecondType>().value(i),
            };
            if field.kind() == "timestamp" {
                let v = i128::from(raw) * nanos(*unit) / field_nanos(field);
                i64::try_from(v).map_or(Value::Null, Value::from)
            } else {
                display()
            }
        }
        DataType::List(_) | DataType::LargeList(_) => {
            let items = field
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            let values = if let DataType::List(_) = array.data_type() {
                array.as_list::<i32>().value(i)
            } else {
                array.as_list::<i64>().value(i)
            };
            Value::Array(
                (0..values.len())
                    .map(|j| value_at(values.as_ref(), j, &items))
                    .collect(),
            )
        }
        DataType::Struct(_) => {
            let s = array.as_struct();
            let mut out = Map::new();
            for f in field.fields.as_deref().unwrap_or_default() {
                let v = s
                    .column_by_name(f.name())
                    .map_or(Value::Null, |c| value_at(c.as_ref(), i, f));
                out.insert(f.name().to_owned(), v);
            }
            Value::Object(out)
        }
        _ => display(),
    }
}

/// A decimal's text from its unscaled value.
fn decimal_text(raw: i128, scale: i8) -> String {
    if scale <= 0 {
        return (raw * 10i128.pow(u32::from(scale.unsigned_abs()))).to_string();
    }
    let scale = usize::from(scale.unsigned_abs());
    let digits = raw.unsigned_abs().to_string();
    let digits = format!("{digits:0>width$}", width = scale + 1);
    let (whole, fraction) = digits.split_at(digits.len() - scale);
    format!("{}{whole}.{fraction}", if raw < 0 { "-" } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_are_classified() {
        assert_eq!(classify("SHOW DATABASES").unwrap(), Query::Namespaces);
        assert_eq!(
            classify("show tables in web;").unwrap(),
            Query::Tables(Some("web".into()))
        );
        assert_eq!(
            classify("DESCRIBE web.clicks").unwrap(),
            Query::Describe("web".into(), "clicks".into())
        );
        let Query::Select {
            tables, limited, ..
        } = classify(
            "WITH x AS (SELECT * FROM web.clicks c WHERE c.id > 1) \
             SELECT x.id FROM x JOIN web.users u ON u.id = x.id, web.other o LIMIT 5",
        )
        .unwrap()
        else {
            panic!("a select")
        };
        assert_eq!(
            tables,
            vec![
                ("web".into(), "clicks".into()),
                ("web".into(), "users".into()),
                ("web".into(), "other".into())
            ]
        );
        assert!(limited);
        assert!(classify("DELETE FROM web.clicks").is_err());
        assert!(classify("SHOW FUNCTIONS").is_err());
    }

    #[test]
    fn decimals_keep_their_scale() {
        assert_eq!(decimal_text(1250, 2), "12.50");
        assert_eq!(decimal_text(-5, 2), "-0.05");
        assert_eq!(decimal_text(7, 0), "7");
        assert_eq!(decimal_text(7, -2), "700");
    }
}
