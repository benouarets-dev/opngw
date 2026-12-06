//! Moving a store from SQLite to PostgreSQL (ADR-0152): an offline copy of every table in one
//! PostgreSQL transaction, verified by row counts and checksums before it commits.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use ring::digest;
use serde::Serialize;
use sqlx::Row as _;
use sqlx::any::AnyRow;
use sqlx_core::any::AnyValueKind;

use super::db::{DbConn, Engine};
use super::{SqlStore, StoreError, StoreResult};

/// Rows per multi-row `INSERT` (bounded by PostgreSQL's 65 535 parameters).
const BATCH_PARAMETERS: usize = 30_000;

/// Result per table.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TableReport {
    /// Table name.
    pub table: String,
    /// Rows copied (equal on both sides).
    pub rows: u64,
    /// SHA-256 over all rows in primary-key order (equal on both sides).
    pub sha256: String,
}

/// Result of a migration.
#[derive(Debug, Clone, Serialize)]
pub struct MigrationReport {
    /// Applied migration versions (equal on both sides).
    pub migrations: usize,
    /// Tables in copy order.
    pub tables: Vec<TableReport>,
    /// Whether the copy was rolled back on purpose (`--dry-run`).
    pub dry_run: bool,
}

/// Column type on the PostgreSQL side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Int,
    Real,
    Text,
    Bytes,
}

/// A value normalized to its target column type.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
}

#[derive(Debug)]
struct Table {
    name: String,
    columns: Vec<(String, Kind)>,
    order_by: Vec<String>,
    /// Self-references: (column, referenced column).
    self_refs: Vec<(String, String)>,
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Copies the SQLite store `from` into the empty, migrated PostgreSQL store `to`, verifies it and
/// commits (rolls back with `dry_run`). `from` is held under `BEGIN IMMEDIATE` meanwhile.
///
/// # Errors
///
/// Returns an error when a precondition of ADR-0152 §2 fails, a value does not fit its target
/// column, or the verification finds a difference; the target is left unchanged then.
pub async fn sqlite_to_postgres(
    from: &SqlStore,
    to: &SqlStore,
    dry_run: bool,
) -> StoreResult<MigrationReport> {
    if from.engine() != Engine::Sqlite || to.engine() != Engine::Postgres {
        return Err(StoreError::Invalid(
            "the source must be SQLite and the target PostgreSQL".into(),
        ));
    }
    let mut source = from.pool.begin_write().await?;
    let mut target = to.pool.begin_write().await?;

    let source_versions: BTreeSet<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success = 1")
            .fetch_all(&mut *source)
            .await?
            .into_iter()
            .collect();
    let target_versions: BTreeSet<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut *target)
            .await?
            .into_iter()
            .collect();
    if source_versions != target_versions {
        return Err(StoreError::Invalid(format!(
            "migration versions differ: only SQLite {:?}, only PostgreSQL {:?}",
            source_versions
                .difference(&target_versions)
                .collect::<Vec<_>>(),
            target_versions
                .difference(&source_versions)
                .collect::<Vec<_>>()
        )));
    }
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *target)
        .await?;
    if users > 0 {
        return Err(StoreError::Invalid(
            "the PostgreSQL database is in use (it has users); migrate into a new database".into(),
        ));
    }

    let tables = tables(&mut source, &mut target).await?;
    // Seed rows written by the migrations are copied from the source like everything else.
    for table in tables.iter().rev() {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {}",
            quote(&table.name)
        )))
        .execute(&mut *target)
        .await?;
    }
    let mut reports = Vec::with_capacity(tables.len());
    for table in &tables {
        let rows = read(&mut source, table).await?;
        insert(&mut target, table, &rows).await?;
        reset_identity(&mut target, table).await?;
        let expected = report(table, &rows);
        let copied = report(table, &read(&mut target, table).await?);
        if copied != expected {
            return Err(StoreError::Invalid(format!(
                "verification failed for {}: SQLite {} rows {}, PostgreSQL {} rows {}",
                table.name, expected.rows, expected.sha256, copied.rows, copied.sha256
            )));
        }
        reports.push(expected);
    }
    if dry_run {
        target.rollback().await?;
    } else {
        target.commit().await?;
    }
    source.rollback().await?;
    Ok(MigrationReport {
        migrations: source_versions.len(),
        tables: reports,
        dry_run,
    })
}

/// Tables of both sides in foreign-key order, with column types from PostgreSQL.
#[allow(clippy::too_many_lines)]
async fn tables(source: &mut DbConn, target: &mut DbConn) -> StoreResult<Vec<Table>> {
    let names: BTreeSet<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' \
         ESCAPE '\\' AND name <> '_sqlx_migrations'",
    )
    .fetch_all(&mut *source)
    .await?
    .into_iter()
    .collect();
    let target_names: BTreeSet<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
         AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&mut *target)
    .await?
    .into_iter()
    .collect();
    if names != target_names {
        return Err(StoreError::Invalid(format!(
            "tables differ: only SQLite {:?}, only PostgreSQL {:?}",
            names.difference(&target_names).collect::<Vec<_>>(),
            target_names.difference(&names).collect::<Vec<_>>()
        )));
    }
    let mut parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut specs: BTreeMap<String, Table> = BTreeMap::new();
    for name in &names {
        let foreign: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT \"from\", \"table\", COALESCE(\"to\", '') FROM pragma_foreign_key_list(?1)",
        )
        .bind(name)
        .fetch_all(&mut *source)
        .await?;
        let mut self_refs = Vec::new();
        let mut deps = BTreeSet::new();
        for (from, parent, to) in foreign {
            if &parent == name {
                self_refs.push((from, to));
            } else {
                deps.insert(parent);
            }
        }
        parents.insert(name.clone(), deps);
        let pk: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")
                .bind(name)
                .fetch_all(&mut *source)
                .await?;
        let types: Vec<(String, String)> = sqlx::query_as(
            "SELECT column_name::text, data_type::text FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = ? ORDER BY ordinal_position",
        )
        .bind(name)
        .fetch_all(&mut *target)
        .await?;
        let source_columns: BTreeSet<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info(?1)")
                .bind(name)
                .fetch_all(&mut *source)
                .await?
                .into_iter()
                .collect();
        let mut columns = Vec::with_capacity(types.len());
        for (column, data_type) in types {
            let kind = match data_type.as_str() {
                "bigint" | "integer" | "smallint" => Kind::Int,
                "double precision" | "real" => Kind::Real,
                "bytea" => Kind::Bytes,
                "text" | "character varying" => Kind::Text,
                other => {
                    return Err(StoreError::Invalid(format!(
                        "{name}.{column}: unsupported PostgreSQL type {other}"
                    )));
                }
            };
            columns.push((column, kind));
        }
        let target_columns: BTreeSet<String> = columns.iter().map(|(c, _)| c.clone()).collect();
        if source_columns != target_columns {
            return Err(StoreError::Invalid(format!(
                "{name}: columns differ (SQLite {source_columns:?}, PostgreSQL {target_columns:?})"
            )));
        }
        let order_by = if pk.is_empty() {
            columns.iter().map(|(c, _)| c.clone()).collect()
        } else {
            pk
        };
        specs.insert(
            name.clone(),
            Table {
                name: name.clone(),
                columns,
                order_by,
                self_refs,
            },
        );
    }
    // Topological order: parents first.
    let mut ordered = Vec::with_capacity(specs.len());
    let mut done: BTreeSet<String> = BTreeSet::new();
    while done.len() < names.len() {
        let ready: Vec<String> = names
            .iter()
            .filter(|n| !done.contains(*n))
            .filter(|n| {
                parents[*n]
                    .iter()
                    .all(|p| done.contains(p) || !names.contains(p))
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            let rest: Vec<&String> = names.iter().filter(|n| !done.contains(*n)).collect();
            return Err(StoreError::Invalid(format!(
                "foreign keys form a cycle among {rest:?}"
            )));
        }
        for name in ready {
            done.insert(name.clone());
            if let Some(spec) = specs.remove(&name) {
                ordered.push(spec);
            }
        }
    }
    Ok(ordered)
}

fn kind_of(row: &AnyRow, index: usize) -> StoreResult<AnyValueKind> {
    let raw = row.try_get_raw(index)?;
    Ok(sqlx::ValueRef::to_owned(&raw).kind)
}

/// Normalizes a stored value to its target type without reinterpreting it.
fn normalize(table: &str, column: &str, kind: Kind, value: AnyValueKind) -> StoreResult<Value> {
    let bad = |v: &AnyValueKind| {
        StoreError::Invalid(format!(
            "{table}.{column}: value {v:?} does not fit {kind:?}"
        ))
    };
    Ok(match (kind, value) {
        (_, AnyValueKind::Null(_)) => Value::Null,
        (Kind::Int, AnyValueKind::BigInt(i)) => Value::Int(i),
        (Kind::Int, AnyValueKind::Integer(i)) => Value::Int(i64::from(i)),
        (Kind::Int, AnyValueKind::SmallInt(i)) => Value::Int(i64::from(i)),
        (Kind::Int, AnyValueKind::Bool(b)) => Value::Int(i64::from(b)),
        (Kind::Real, AnyValueKind::Double(f)) => Value::Real(f),
        (Kind::Real, AnyValueKind::Real(f)) => Value::Real(f64::from(f)),
        #[allow(clippy::cast_precision_loss)]
        (Kind::Real, AnyValueKind::BigInt(i)) => Value::Real(i as f64),
        (Kind::Text, AnyValueKind::Text(t)) => Value::Text((*t).clone()),
        (Kind::Text, AnyValueKind::TextSlice(t)) => Value::Text(t.to_string()),
        (Kind::Bytes, AnyValueKind::Blob(b)) => Value::Bytes((*b).clone()),
        (Kind::Bytes, AnyValueKind::Text(t)) => Value::Bytes(t.as_bytes().to_vec()),
        (_, other) => return Err(bad(&other)),
    })
}

async fn read(conn: &mut DbConn, table: &Table) -> StoreResult<Vec<Vec<Value>>> {
    let columns: Vec<String> = table.columns.iter().map(|(c, _)| quote(c)).collect();
    let order: Vec<String> = table.order_by.iter().map(|c| quote(c)).collect();
    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        columns.join(", "),
        quote(&table.name),
        order.join(", ")
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut values = Vec::with_capacity(table.columns.len());
        for (i, (column, kind)) in table.columns.iter().enumerate() {
            values.push(normalize(&table.name, column, *kind, kind_of(row, i)?)?);
        }
        out.push(values);
    }
    Ok(out)
}

/// Rows in an order that inserts parents of self-references first.
fn parent_first(table: &Table, rows: &[Vec<Value>]) -> StoreResult<Vec<usize>> {
    if table.self_refs.is_empty() {
        return Ok((0..rows.len()).collect());
    }
    let index = |name: &str| table.columns.iter().position(|(c, _)| c == name);
    let refs: Vec<(usize, usize)> = table
        .self_refs
        .iter()
        .filter_map(|(from, to)| {
            // An implicit reference (no column named) points to the primary key.
            let to = index(to).or_else(|| index(table.order_by.first()?))?;
            Some((index(from)?, to))
        })
        .collect();
    let key = |v: &Value| format!("{v:?}");
    let mut present: Vec<HashSet<String>> = vec![HashSet::new(); refs.len()];
    let mut pending: Vec<usize> = (0..rows.len()).collect();
    let mut order = Vec::with_capacity(rows.len());
    while !pending.is_empty() {
        let (ready, rest): (Vec<usize>, Vec<usize>) = pending.iter().partition(|&&r| {
            refs.iter().enumerate().all(|(k, (from, _))| {
                rows[r][*from] == Value::Null || present[k].contains(&key(&rows[r][*from]))
            })
        });
        if ready.is_empty() {
            return Err(StoreError::Invalid(format!(
                "{}: rows reference each other in a cycle",
                table.name
            )));
        }
        for r in ready {
            for (k, (_, to)) in refs.iter().enumerate() {
                present[k].insert(key(&rows[r][*to]));
            }
            order.push(r);
        }
        pending = rest;
    }
    Ok(order)
}

async fn insert(conn: &mut DbConn, table: &Table, rows: &[Vec<Value>]) -> StoreResult<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let order = parent_first(table, rows)?;
    let width = table.columns.len().max(1);
    let per_batch = (BATCH_PARAMETERS / width).max(1);
    // With self-references a batch may only hold rows whose parents are already inserted;
    // inserting one row at a time keeps that true without tracking batches.
    let per_batch = if table.self_refs.is_empty() {
        per_batch
    } else {
        1
    };
    let columns: Vec<String> = table.columns.iter().map(|(c, _)| quote(c)).collect();
    let placeholders = format!("({})", vec!["?"; width].join(", "));
    for chunk in order.chunks(per_batch) {
        let mut sql = format!(
            "INSERT INTO {} ({}) VALUES ",
            quote(&table.name),
            columns.join(", ")
        );
        for (i, _) in chunk.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&placeholders);
        }
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for &r in chunk {
            for (value, (_, kind)) in rows[r].iter().zip(&table.columns) {
                query = match (value, kind) {
                    (Value::Null, Kind::Int) => query.bind(None::<i64>),
                    (Value::Null, Kind::Real) => query.bind(None::<f64>),
                    (Value::Null, Kind::Text) => query.bind(None::<String>),
                    (Value::Null, Kind::Bytes) => query.bind(None::<Vec<u8>>),
                    (Value::Int(i), _) => query.bind(*i),
                    (Value::Real(f), _) => query.bind(*f),
                    (Value::Text(t), _) => query.bind(t.clone()),
                    (Value::Bytes(b), _) => query.bind(b.clone()),
                };
            }
        }
        query.execute(&mut *conn).await?;
    }
    Ok(())
}

async fn reset_identity(conn: &mut DbConn, table: &Table) -> StoreResult<()> {
    let identity: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = ? AND is_identity = 'YES'",
    )
    .bind(&table.name)
    .fetch_all(&mut *conn)
    .await?;
    for column in identity {
        let sql = format!(
            "SELECT 1 FROM (SELECT setval(pg_get_serial_sequence(?, ?), \
             COALESCE((SELECT MAX({c}) FROM {t}), 1), (SELECT MAX({c}) FROM {t}) IS NOT NULL)) s",
            c = quote(&column),
            t = quote(&table.name)
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&table.name)
            .bind(&column)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Row count and SHA-256 over `tag ‖ length ‖ bytes` of every value, rows in key order.
fn report(table: &Table, rows: &[Vec<Value>]) -> TableReport {
    let mut hash = digest::Context::new(&digest::SHA256);
    for row in rows {
        for value in row {
            let (tag, bytes): (u8, Vec<u8>) = match value {
                Value::Null => (0, Vec::new()),
                Value::Int(i) => (1, i.to_be_bytes().to_vec()),
                Value::Real(f) => (2, f.to_bits().to_be_bytes().to_vec()),
                Value::Text(t) => (3, t.as_bytes().to_vec()),
                Value::Bytes(b) => (4, b.clone()),
            };
            hash.update(&[tag]);
            hash.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
            hash.update(&bytes);
        }
    }
    let mut hex = String::with_capacity(64);
    for byte in hash.finish().as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    TableReport {
        table: table.name.clone(),
        rows: u64::try_from(rows.len()).unwrap_or(u64::MAX),
        sha256: hex,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock;

    /// Runs only with `OPNGW_TEST_POSTGRES_URL` (ADR-0150 §6).
    #[tokio::test]
    async fn copies_and_verifies_sqlite_into_postgres() {
        if std::env::var("OPNGW_TEST_POSTGRES_URL").is_err() {
            return;
        }
        let from = SqlStore::open("sqlite::memory:").await.unwrap();
        let now = clock::format(clock::now());
        let (org, tenant, user) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );
        for sql in [
            format!(
                "INSERT INTO organizations (id, name, slug, created_at) VALUES ('{org}', 'Acme', 'acme', '{now}')"
            ),
            format!(
                "INSERT INTO tenants (id, organization_id, name, slug, created_at) VALUES ('{tenant}', '{org}', 'Default', 'default', '{now}')"
            ),
            format!(
                "INSERT INTO users (id, email, display_name, super_admin, created_at) VALUES ('{user}', 'a@example.com', 'Ä \"quoted\"', 1, '{now}')"
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&from.pool)
                .await
                .unwrap();
        }
        let to = SqlStore::open_for_tests().await.unwrap();
        let dry = sqlite_to_postgres(&from, &to, true).await.unwrap();
        assert!(dry.dry_run);
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&to.pool)
            .await
            .unwrap();
        assert_eq!(users, 0, "a dry run leaves PostgreSQL unchanged");
        let report = sqlite_to_postgres(&from, &to, false).await.unwrap();
        assert_eq!(report.tables, dry.tables);
        let users = report.tables.iter().find(|t| t.table == "users").unwrap();
        assert_eq!(users.rows, 1);
        let name: String = sqlx::query_scalar("SELECT display_name FROM users")
            .fetch_one(&to.pool)
            .await
            .unwrap();
        assert_eq!(name, "Ä \"quoted\"");
        // A second run refuses a database in use.
        assert!(sqlite_to_postgres(&from, &to, false).await.is_err());
    }
}
