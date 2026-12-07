//! Engine-neutral database access of the store (ADR-0150).
//!
//! The store runs on the `sqlx::Any` driver. [`Db`], [`Tx`] and [`Conn`] implement
//! [`sqlx::Executor`] themselves: SQLite receives every query unchanged, PostgreSQL receives it
//! after one rewrite step ([`postgres_sql`]: `?` → `$n`, `LIKE` → `ILIKE`, `instr` → `strpos`,
//! `group_concat` → `string_agg`) with bound booleans turned into integers (both schemas store flags as 0/1). Write transactions
//! ([`Db::begin_write`]) keep SQLite's single-writer semantics on PostgreSQL with one
//! installation-wide advisory lock.

use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::panic::Location;
use std::pin::Pin;
use std::time::{Duration, Instant};

use sqlx::any::{
    Any, AnyArguments, AnyQueryResult, AnyRow, AnyStatement, AnyTypeInfo, AnyTypeInfoKind,
    AnyValueRef,
};
use sqlx::error::BoxDynError;
use sqlx::pool::PoolConnection;
use sqlx::{
    AnyConnection, AnyPool, AssertSqlSafe, Decode, Describe, Either, Execute, Executor, SqlStr,
    Transaction, Type, ValueRef,
};
use sqlx_core::any::AnyValueKind;
use tokio_stream::{Stream, StreamExt as _};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

/// Key of the installation-wide write lock on PostgreSQL (`pg_advisory_xact_lock`).
pub const WRITE_LOCK: i64 = 7_421_000_150;

/// Database engine behind the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// SQLite (default, single control plane instance).
    Sqlite,
    /// PostgreSQL 14 or newer (several instances, ADR-0151).
    Postgres,
}

impl Engine {
    /// Engine of a `[database] url`.
    #[must_use]
    pub fn of_url(url: &str) -> Option<Self> {
        if url.starts_with("sqlite:") {
            Some(Self::Sqlite)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Some(Self::Postgres)
        } else {
            None
        }
    }

    /// Name used in logs and errors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sqlite => "SQLite",
            Self::Postgres => "PostgreSQL",
        }
    }
}

/// Connection pool of the store.
#[derive(Debug, Clone)]
pub struct Db {
    pool: AnyPool,
    engine: Engine,
}

impl Db {
    /// Wraps an `Any` pool connected to `engine`.
    #[must_use]
    pub const fn new(pool: AnyPool, engine: Engine) -> Self {
        Self { pool, engine }
    }

    /// The engine.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        self.engine
    }

    /// The underlying pool (migrations, maintenance).
    #[must_use]
    pub const fn any(&self) -> &AnyPool {
        &self.pool
    }

    /// Closes the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Starts a write transaction: `BEGIN IMMEDIATE` on SQLite, `BEGIN` plus the
    /// installation-wide advisory lock on PostgreSQL (ADR-0150 §3). A transaction that holds the
    /// write lock for [`SLOW_TRANSACTION`] or longer (its commit included) is logged with the
    /// place that started it.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    #[track_caller]
    pub fn begin_write(&self) -> impl Future<Output = Result<Tx, sqlx::Error>> + Send + '_ {
        let caller = Location::caller();
        async move {
            match self.engine {
                Engine::Sqlite => Ok(Tx::new(
                    self.pool.begin_with("BEGIN IMMEDIATE").await?,
                    self.engine,
                    caller,
                )),
                Engine::Postgres => self.locked(caller).await,
            }
        }
    }

    /// Starts a transaction: deferred `BEGIN` on SQLite (the write lock is taken on the first
    /// write), on PostgreSQL the same as [`Self::begin_write`].
    ///
    /// # Errors
    ///
    /// Returns the database error.
    #[track_caller]
    pub fn begin(&self) -> impl Future<Output = Result<Tx, sqlx::Error>> + Send + '_ {
        let caller = Location::caller();
        async move {
            match self.engine {
                Engine::Sqlite => Ok(Tx::new(self.pool.begin().await?, self.engine, caller)),
                Engine::Postgres => self.locked(caller).await,
            }
        }
    }

    /// Kept for the call shape of `Pool::begin_with`; any statement means a write transaction.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    #[track_caller]
    pub fn begin_with(
        &self,
        _statement: &'static str,
    ) -> impl Future<Output = Result<Tx, sqlx::Error>> + Send + '_ {
        self.begin_write()
    }

    async fn locked(&self, caller: &'static Location<'static>) -> Result<Tx, sqlx::Error> {
        let mut tx = Tx::new(self.pool.begin().await?, self.engine, caller);
        sqlx::query("SELECT 1 FROM (SELECT pg_advisory_xact_lock(?)) AS write_lock")
            .bind(WRITE_LOCK)
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Takes a connection from the pool.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn acquire(&self) -> Result<Conn, sqlx::Error> {
        Ok(Conn(DbConn {
            inner: Inner::Pooled(self.pool.acquire().await?),
            engine: self.engine,
        }))
    }

    /// `json_extract(column, '$.key')` on SQLite, `(column::jsonb ->> 'key')` on PostgreSQL.
    /// `key` must be a plain identifier (it is inlined).
    #[must_use]
    pub fn json_text(&self, column: &str, key: &str) -> String {
        debug_assert!(key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        match self.engine {
            Engine::Sqlite => format!("json_extract({column}, '$.{key}')"),
            Engine::Postgres => format!("({column}::jsonb ->> '{key}')"),
        }
    }
}

/// SQLite functions the store uses that PostgreSQL lacks, as SQL functions in the PostgreSQL
/// database (ADR-0150 §2): `json_each(text)` over a JSON array (column `value`) and
/// `json_extract(text, '$.a.b')` as text, and `pragma_table_info`/`pragma_foreign_key_list` over the
/// catalog for the tenant import (ADR-0071). Installed at every start under the write lock.
const POSTGRES_COMPAT: &str = "\
CREATE OR REPLACE FUNCTION json_each(doc text) RETURNS TABLE (value text) \
    LANGUAGE sql IMMUTABLE STRICT AS \
    $$ SELECT jsonb_array_elements_text(doc::jsonb) $$; \
CREATE OR REPLACE FUNCTION json_extract(doc text, path text) RETURNS text \
    LANGUAGE sql IMMUTABLE STRICT AS \
    $$ SELECT doc::jsonb #>> string_to_array(substr(path, 3), '.') $$; \
CREATE OR REPLACE FUNCTION pragma_table_info(tbl text) RETURNS TABLE (cid bigint, name text) \
    LANGUAGE sql STABLE AS \
    $$ SELECT (a.attnum - 1)::bigint, a.attname::text FROM pg_attribute a \
       WHERE a.attrelid = to_regclass(tbl) AND a.attnum > 0 AND NOT a.attisdropped \
       ORDER BY a.attnum $$; \
CREATE OR REPLACE FUNCTION pragma_foreign_key_list(tbl text) \
    RETURNS TABLE (\"from\" text, \"table\" text, \"to\" text) LANGUAGE sql STABLE AS \
    $$ SELECT a.attname::text, c.confrelid::regclass::text, b.attname::text \
       FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey, c.confkey) AS k(src, dst) \
       JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.src \
       JOIN pg_attribute b ON b.attrelid = c.confrelid AND b.attnum = k.dst \
       WHERE c.contype = 'f' AND c.conrelid = to_regclass(tbl) $$;";

impl Db {
    /// Installs [`POSTGRES_COMPAT`] (no-op on SQLite).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn install_compat(&self) -> Result<(), sqlx::Error> {
        if self.engine == Engine::Sqlite {
            return Ok(());
        }
        let mut tx = self.locked(Location::caller()).await?;
        sqlx::raw_sql(POSTGRES_COMPAT)
            .execute(&mut *tx.conn.connection())
            .await?;
        tx.commit().await
    }
}

enum Inner {
    Tx(Transaction<'static, Any>),
    Pooled(PoolConnection<Any>),
}

/// One connection of the store: inside a transaction or taken from the pool.
pub struct DbConn {
    inner: Inner,
    engine: Engine,
}

impl std::fmt::Debug for DbConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConn")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl DbConn {
    /// The engine.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        self.engine
    }

    fn connection(&mut self) -> &mut AnyConnection {
        match &mut self.inner {
            Inner::Tx(tx) => tx,
            Inner::Pooled(conn) => conn,
        }
    }
}

/// A transaction that holds the write lock this long or longer is logged (every other writer
/// waits for it; on TST a commit stalled for 30 s on 2026-12-07 without a trace of who held it).
pub const SLOW_TRANSACTION: Duration = Duration::from_secs(1);

/// A transaction of the store; `&mut *tx` is an executor.
#[derive(Debug)]
pub struct Tx {
    conn: DbConn,
    /// Where it was started, and since when it holds the transaction.
    caller: &'static Location<'static>,
    opened: Instant,
}

impl Tx {
    fn new(
        tx: Transaction<'static, Any>,
        engine: Engine,
        caller: &'static Location<'static>,
    ) -> Self {
        Self {
            conn: DbConn {
                inner: Inner::Tx(tx),
                engine,
            },
            caller,
            opened: Instant::now(),
        }
    }

    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        let (caller, opened) = (self.caller, self.opened);
        let ending = Instant::now();
        let result = match self.conn.inner {
            Inner::Tx(tx) => tx.commit().await,
            Inner::Pooled(_) => Ok(()),
        };
        slow_transaction(caller, opened, ending, "commit");
        result
    }

    /// Rolls the transaction back.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        let (caller, opened) = (self.caller, self.opened);
        let ending = Instant::now();
        let result = match self.conn.inner {
            Inner::Tx(tx) => tx.rollback().await,
            Inner::Pooled(_) => Ok(()),
        };
        slow_transaction(caller, opened, ending, "rollback");
        result
    }
}

/// Logs a transaction that held the lock for [`SLOW_TRANSACTION`] or longer; returns whether it
/// did. `ending` is when its commit or rollback started.
fn slow_transaction(
    caller: &'static Location<'static>,
    opened: Instant,
    ending: Instant,
    end: &'static str,
) -> bool {
    let held = opened.elapsed();
    if held < SLOW_TRANSACTION {
        return false;
    }
    let end_ms = u64::try_from(ending.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::warn!(
        caller = %caller,
        held_ms = u64::try_from(held.as_millis()).unwrap_or(u64::MAX),
        end,
        end_ms,
        "slow transaction: other writers waited for it"
    );
    true
}

impl Deref for Tx {
    type Target = DbConn;
    fn deref(&self) -> &DbConn {
        &self.conn
    }
}

impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut DbConn {
        &mut self.conn
    }
}

/// A pooled connection outside a transaction; `&mut *conn` is an executor.
#[derive(Debug)]
pub struct Conn(DbConn);

impl Deref for Conn {
    type Target = DbConn;
    fn deref(&self) -> &DbConn {
        &self.0
    }
}

impl DerefMut for Conn {
    fn deref_mut(&mut self) -> &mut DbConn {
        &mut self.0
    }
}

type Portable = (AssertSqlSafe<String>, Option<AnyArguments>);

/// The PostgreSQL form of a query: rewritten text, booleans bound as integers.
fn portable<'q, E: Execute<'q, Any>>(mut query: E) -> Result<Portable, sqlx::Error> {
    let mut arguments = query.take_arguments().map_err(sqlx::Error::Encode)?;
    let sql = query.sql();
    if let Some(arguments) = arguments.as_mut() {
        for value in &mut arguments.values.0 {
            match value {
                AnyValueKind::Bool(b) => *value = AnyValueKind::BigInt(i64::from(*b)),
                AnyValueKind::Null(AnyTypeInfoKind::Bool) => {
                    *value = AnyValueKind::Null(AnyTypeInfoKind::BigInt);
                }
                _ => {}
            }
        }
    }
    Ok((AssertSqlSafe(postgres_sql(sql.as_str())), arguments))
}

/// Logs the statement of a failed PostgreSQL query at debug level (the error itself carries no
/// SQL text, and the PostgreSQL form differs from the source text).
fn logged<T>(sql: &str, result: Result<T, sqlx::Error>) -> Result<T, sqlx::Error> {
    if let Err(error) = &result {
        tracing::debug!(%error, sql, "PostgreSQL statement failed");
    }
    result
}

fn failed_stream<'e, T: Send + 'e>(error: sqlx::Error) -> BoxStream<'e, Result<T, sqlx::Error>> {
    Box::pin(tokio_stream::once(Err(error)))
}

fn failed<'e, T: Send + 'e>(error: sqlx::Error) -> BoxFuture<'e, Result<T, sqlx::Error>> {
    Box::pin(std::future::ready(Err(error)))
}

fn rewritten(engine: Engine, sql: SqlStr) -> SqlStr {
    match engine {
        Engine::Sqlite => sql,
        Engine::Postgres => {
            sqlx::SqlSafeStr::into_sql_str(AssertSqlSafe(postgres_sql(sql.as_str())))
        }
    }
}

impl<'c> Executor<'c> for &'c Db {
    type Database = Any;

    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<'e, Result<Either<AnyQueryResult, AnyRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Any>,
    {
        match self.engine {
            Engine::Sqlite => self.pool.fetch_many(query),
            Engine::Postgres => match portable(query) {
                Ok(query) => {
                    let sql = query.0.0.clone();
                    Box::pin(self.pool.fetch_many(query).map(move |r| logged(&sql, r)))
                }
                Err(error) => failed_stream(error),
            },
        }
    }

    fn fetch_optional<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxFuture<'e, Result<Option<AnyRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Any>,
    {
        match self.engine {
            Engine::Sqlite => self.pool.fetch_optional(query),
            Engine::Postgres => match portable(query) {
                Ok(query) => {
                    let sql = query.0.0.clone();
                    let fetch = self.pool.fetch_optional(query);
                    Box::pin(async move { logged(&sql, fetch.await) })
                }
                Err(error) => failed(error),
            },
        }
    }

    fn prepare_with<'e>(
        self,
        sql: SqlStr,
        parameters: &'e [AnyTypeInfo],
    ) -> BoxFuture<'e, Result<AnyStatement, sqlx::Error>>
    where
        'c: 'e,
    {
        self.pool
            .prepare_with(rewritten(self.engine, sql), parameters)
    }

    fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<Describe<Any>, sqlx::Error>>
    where
        'c: 'e,
    {
        self.pool.describe(rewritten(self.engine, sql))
    }
}

impl<'c> Executor<'c> for &'c mut DbConn {
    type Database = Any;

    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<'e, Result<Either<AnyQueryResult, AnyRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Any>,
    {
        match self.engine {
            Engine::Sqlite => self.connection().fetch_many(query),
            Engine::Postgres => match portable(query) {
                Ok(query) => {
                    let sql = query.0.0.clone();
                    Box::pin(
                        self.connection()
                            .fetch_many(query)
                            .map(move |r| logged(&sql, r)),
                    )
                }
                Err(error) => failed_stream(error),
            },
        }
    }

    fn fetch_optional<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxFuture<'e, Result<Option<AnyRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Any>,
    {
        match self.engine {
            Engine::Sqlite => self.connection().fetch_optional(query),
            Engine::Postgres => match portable(query) {
                Ok(query) => {
                    let sql = query.0.0.clone();
                    let fetch = self.connection().fetch_optional(query);
                    Box::pin(async move { logged(&sql, fetch.await) })
                }
                Err(error) => failed(error),
            },
        }
    }

    fn prepare_with<'e>(
        self,
        sql: SqlStr,
        parameters: &'e [AnyTypeInfo],
    ) -> BoxFuture<'e, Result<AnyStatement, sqlx::Error>>
    where
        'c: 'e,
    {
        let engine = self.engine;
        self.connection()
            .prepare_with(rewritten(engine, sql), parameters)
    }

    fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<Describe<Any>, sqlx::Error>>
    where
        'c: 'e,
    {
        let engine = self.engine;
        self.connection().describe(rewritten(engine, sql))
    }
}

/// Rewrites SQLite query text for PostgreSQL: `?` → `$1 … $n`, the keyword `LIKE` → `ILIKE`,
/// `instr(` → `strpos(`, `group_concat(` → `string_agg(`. String literals, quoted identifiers and comments are left alone.
#[must_use]
pub fn postgres_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0u32;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\'' | b'"' => {
                let end = bytes[i + 1..]
                    .iter()
                    .position(|&b| b == c)
                    .map_or(bytes.len(), |p| i + 2 + p);
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                let end = bytes[i..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len(), |p| i + p);
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'?' => {
                // `?NNN` keeps its number (SQLite numbered parameters), a bare `?` takes the next.
                let digits = bytes[i + 1..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                out.push('$');
                if digits == 0 {
                    n += 1;
                    out.push_str(&n.to_string());
                } else {
                    out.push_str(&sql[i + 1..=i + digits]);
                }
                i += 1 + digits;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let end = bytes[i..]
                    .iter()
                    .position(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'.'))
                    .map_or(bytes.len(), |p| i + p);
                let word = &sql[i..end];
                if word.eq_ignore_ascii_case("like") {
                    out.push_str("ILIKE");
                } else if word.eq_ignore_ascii_case("instr") && bytes.get(end) == Some(&b'(') {
                    out.push_str("strpos");
                } else if word.eq_ignore_ascii_case("group_concat") && bytes.get(end) == Some(&b'(')
                {
                    out.push_str("string_agg");
                } else {
                    out.push_str(word);
                }
                i = end;
            }
            _ => {
                let len = sql[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&sql[i..i + len]);
                i += len;
            }
        }
    }
    out
}

/// A flag stored as 0/1 (both engines) that decodes into `bool`; use it as
/// `#[sqlx(try_from = "Flag")]` on `bool` fields and in tuple rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag(pub bool);

/// An optional flag stored as 0/1/NULL; `#[sqlx(try_from = "OptFlag")]` on `Option<bool>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptFlag(pub Option<bool>);

impl From<Flag> for bool {
    fn from(flag: Flag) -> Self {
        flag.0
    }
}

impl From<OptFlag> for Option<bool> {
    fn from(flag: OptFlag) -> Self {
        flag.0
    }
}

fn flag_of(value: &AnyValueRef<'_>) -> Result<Option<bool>, BoxDynError> {
    let owned = ValueRef::to_owned(value);
    match owned.kind {
        AnyValueKind::Null(_) => Ok(None),
        AnyValueKind::Bool(b) => Ok(Some(b)),
        AnyValueKind::SmallInt(i) => Ok(Some(i != 0)),
        AnyValueKind::Integer(i) => Ok(Some(i != 0)),
        AnyValueKind::BigInt(i) => Ok(Some(i != 0)),
        ref other => Err(format!("expected a 0/1 flag, got {other:?}").into()),
    }
}

impl Type<Any> for Flag {
    fn type_info() -> AnyTypeInfo {
        <i64 as Type<Any>>::type_info()
    }
    fn compatible(_: &AnyTypeInfo) -> bool {
        true
    }
}

impl Type<Any> for OptFlag {
    fn type_info() -> AnyTypeInfo {
        <i64 as Type<Any>>::type_info()
    }
    fn compatible(_: &AnyTypeInfo) -> bool {
        true
    }
}

impl<'r> Decode<'r, Any> for Flag {
    fn decode(value: AnyValueRef<'r>) -> Result<Self, BoxDynError> {
        flag_of(&value)?
            .map(Flag)
            .ok_or_else(|| "unexpected NULL flag".into())
    }
}

impl<'r> Decode<'r, Any> for OptFlag {
    fn decode(value: AnyValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(Self(flag_of(&value)?))
    }
}

/// Any integer-like value (`SMALLINT`, `INTEGER`, `BIGINT`, `BOOLEAN`) as `i64`, for code that
/// reads columns without knowing their type (tenant transfer, migration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Int(pub i64);

impl Type<Any> for Int {
    fn type_info() -> AnyTypeInfo {
        <i64 as Type<Any>>::type_info()
    }
    fn compatible(_: &AnyTypeInfo) -> bool {
        true
    }
}

impl<'r> Decode<'r, Any> for Int {
    fn decode(value: AnyValueRef<'r>) -> Result<Self, BoxDynError> {
        match ValueRef::to_owned(&value).kind {
            AnyValueKind::Bool(b) => Ok(Self(i64::from(b))),
            AnyValueKind::SmallInt(i) => Ok(Self(i64::from(i))),
            AnyValueKind::Integer(i) => Ok(Self(i64::from(i))),
            AnyValueKind::BigInt(i) => Ok(Self(i)),
            ref other => Err(format!("expected an integer, got {other:?}").into()),
        }
    }
}

/// The name of a unit enum variant as serde writes it (`rename_all = "snake_case"`).
///
/// # Errors
///
/// Fails for anything that does not serialize to a JSON string.
pub fn enum_text<T: serde::Serialize>(value: &T) -> Result<String, BoxDynError> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(text) => Ok(text),
        other => Err(format!("not a unit enum variant: {other}").into()),
    }
}

/// Stores unit enums as their serde name in a `TEXT` column on both engines (the `sqlx::Type`
/// derive only targets concrete drivers, not `Any`).
macro_rules! text_enum {
    ($($t:ty),+ $(,)?) => {$(
        impl ::sqlx::Type<::sqlx::Any> for $t {
            fn type_info() -> ::sqlx::any::AnyTypeInfo {
                <String as ::sqlx::Type<::sqlx::Any>>::type_info()
            }
        }
        impl ::sqlx::Encode<'_, ::sqlx::Any> for $t {
            fn encode_by_ref(
                &self,
                buf: &mut <::sqlx::Any as ::sqlx::Database>::ArgumentBuffer,
            ) -> Result<::sqlx::encode::IsNull, ::sqlx::error::BoxDynError> {
                let text = $crate::store::db::enum_text(self)?;
                <String as ::sqlx::Encode<'_, ::sqlx::Any>>::encode(text, buf)
            }
        }
        impl<'r> ::sqlx::Decode<'r, ::sqlx::Any> for $t {
            fn decode(
                value: ::sqlx::any::AnyValueRef<'r>,
            ) -> Result<Self, ::sqlx::error::BoxDynError> {
                let text = <String as ::sqlx::Decode<'r, ::sqlx::Any>>::decode(value)?;
                Ok(::serde_json::from_value(::serde_json::Value::String(text))?)
            }
        }
    )+};
}
pub(crate) use text_enum;

#[cfg(test)]
mod tests {
    use super::*;

    /// Collects the log output of the current thread.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A write transaction held for longer than [`SLOW_TRANSACTION`] (here by an artificial
    /// delay before its commit) is logged with the place that started it; a quick one is not.
    #[tokio::test]
    async fn slow_write_transactions_are_logged_with_their_caller() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let store = super::super::SqlStore::open_for_tests().await.unwrap();
        let db = &store.pool;
        let quick = db.begin_write().await.unwrap();
        quick.commit().await.unwrap();
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(
            !logged.contains("slow transaction"),
            "a quick one is not logged: {logged}"
        );
        let line = line!() + 1;
        let mut slow = db.begin_write().await.unwrap();
        sqlx::query("CREATE TABLE slow_tx (x INTEGER)")
            .execute(&mut *slow)
            .await
            .unwrap();
        tokio::time::sleep(SLOW_TRANSACTION + Duration::from_millis(100)).await;
        slow.commit().await.unwrap();
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("slow transaction"), "{logged}");
        assert!(logged.contains(&format!("store/db.rs:{line}")), "{logged}");
        assert!(logged.contains("end=\"commit\""), "{logged}");
    }

    #[test]
    fn rewrites_placeholders_like_and_instr_outside_literals() {
        assert_eq!(
            postgres_sql(
                "SELECT a FROM t WHERE b = ? AND c LIKE ? AND d = '?' AND instr(e, ?) > 0"
            ),
            "SELECT a FROM t WHERE b = $1 AND c ILIKE $2 AND d = '?' AND strpos(e, $3) > 0"
        );
        assert_eq!(
            postgres_sql("SELECT \"like\", likes, instr FROM t -- ? like\nWHERE x = ?"),
            "SELECT \"like\", likes, instr FROM t -- ? like\nWHERE x = $1"
        );
        assert_eq!(
            postgres_sql("a NOT LIKE 'ä?' || ?"),
            "a NOT ILIKE 'ä?' || $1"
        );
        assert_eq!(
            postgres_sql("SELECT group_concat(r, ' ') FROM t"),
            "SELECT string_agg(r, ' ') FROM t"
        );
        assert_eq!(
            postgres_sql("x = ?1 AND y <> ?1 AND z = ?2"),
            "x = $1 AND y <> $1 AND z = $2"
        );
    }

    #[test]
    fn booleans_are_bound_as_integers_for_postgres() {
        let (sql, arguments) = portable(sqlx::query("SELECT ?, ?").bind(true).bind(None::<bool>))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sql.0, "SELECT $1, $2");
        let Some(arguments) = arguments else {
            panic!("no arguments")
        };
        let values = arguments.values.0;
        assert!(matches!(values[0], AnyValueKind::BigInt(1)));
        assert!(matches!(
            values[1],
            AnyValueKind::Null(AnyTypeInfoKind::BigInt)
        ));
    }

    #[test]
    fn engine_follows_the_url_scheme() {
        assert_eq!(Engine::of_url("sqlite::memory:"), Some(Engine::Sqlite));
        assert_eq!(Engine::of_url("postgres://h/db"), Some(Engine::Postgres));
        assert_eq!(Engine::of_url("postgresql://h/db"), Some(Engine::Postgres));
        assert_eq!(Engine::of_url("mysql://h/db"), None);
    }
}
