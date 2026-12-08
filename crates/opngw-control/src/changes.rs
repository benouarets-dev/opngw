//! Database change streams (ADR-0128): every live deployment's database resources with
//! `changes` are read by a pump in the hosting loop. SQLite streams come from triggers into
//! `opngw_changes` ([`sqlite`]), PostgreSQL streams from a logical replication slot
//! ([`postgres`]). One control plane at a time reads a stream (a lease in
//! `database_change_streams`); a pass keeps the capture current, trims the source (events older
//! than the retention) and records the stream's state for the API.

pub mod postgres;
pub mod sqlite;
pub mod webhooks;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use opngw_core::manifest::{ChangeStream, DatabaseWebhook, Manifest, ResourceKind};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{AppDeployment, ChangeStreamState, ChangeWebhookDelivery, WebhookState};

/// Largest event (ADR-0128 §2); a larger one loses `record` and `old_record`.
pub const MAX_EVENT: usize = 64 << 10;
/// Events per read.
pub const READ_LIMIT: usize = 500;
/// How long a pass may hold a stream.
const LEASE: Duration = Duration::from_secs(30);
/// Pause between passes of one stream: SQLite costs a request to the database node, PostgreSQL a
/// statement through the runner.
const SQLITE_PAUSE: Duration = Duration::from_secs(2);
const POSTGRES_PAUSE: Duration = Duration::from_secs(5);
/// How often streams that left the manifest are stopped.
const SWEEP: Duration = Duration::from_secs(30);
/// Longest error kept in a stream's state.
const MAX_ERROR: usize = 4096;

/// The operation of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeType {
    Insert,
    Update,
    Delete,
    Truncate,
}

impl ChangeType {
    /// The event's `type`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Truncate => "TRUNCATE",
        }
    }
}

/// The engine of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Sqlite,
    Postgres,
}

impl Engine {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// A row of an event: column → value; none where the event has none.
pub type Row = Option<Map<String, Value>>;

/// Which tables a stream captures (`schema.table` on PostgreSQL, the name on SQLite).
pub type Captures<'a> = &'a (dyn Fn(&str) -> bool + Sync);

/// What a read of the source gives.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Batch {
    /// Events after the cursor read, of captured tables.
    pub events: Vec<Value>,
    /// The cursor of the last change read, captured or not (a reader continues after it).
    pub last: Option<String>,
    /// Events in the source.
    pub pending: u64,
    /// When the oldest of them was written, in Unix milliseconds.
    pub oldest_ms: Option<i64>,
    /// The newest cursor in the source.
    pub newest: Option<String>,
    /// The oldest cursor still in the source (SQLite; a reader whose cursor is more than one
    /// event below it lost events to a trim, ADR-0170 §5).
    pub oldest: Option<String>,
}

/// An integer outside ±(2^53 − 1) as a decimal string (ADR-0083's rule).
#[must_use]
pub fn safe_integer(value: Value) -> Value {
    const SAFE: i64 = (1 << 53) - 1;
    match &value {
        Value::Number(n) if n.as_i64().is_some_and(|i| !(-SAFE..=SAFE).contains(&i)) => {
            Value::String(n.to_string())
        }
        Value::Number(n) if n.is_u64() && n.as_i64().is_none() => Value::String(n.to_string()),
        _ => value,
    }
}

/// Unix milliseconds as ISO 8601 in UTC with milliseconds.
#[must_use]
pub fn iso_ms(ms: i64) -> String {
    let at = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

/// An event (ADR-0128 §2): `(resource, engine, cursor)`, `(type, schema, table)`, the commit
/// time and `(primary_key, record, old_record)`.
#[must_use]
pub fn event(
    (resource, engine, cursor): (&str, &str, &str),
    (kind, schema, table): (ChangeType, &str, &str),
    at_ms: i64,
    (primary_key, record, old_record): (Row, Row, Row),
) -> Value {
    let mut out = json!({
        "id": format!("{resource}:{cursor}"),
        "cursor": cursor,
        "database": resource,
        "engine": engine,
        "type": kind.as_str(),
        "schema": schema,
        "table": table,
        "commit_timestamp": iso_ms(at_ms),
        "primary_key": primary_key,
        "record": record,
        "old_record": old_record,
    });
    if out.to_string().len() > MAX_EVENT {
        out["record"] = Value::Null;
        out["old_record"] = Value::Null;
        out["too_large"] = Value::Bool(true);
        if out.to_string().len() > MAX_EVENT {
            out["primary_key"] = Value::Null;
        }
    }
    out
}

/// The resources of a manifest with a change stream.
#[must_use]
pub fn streams_of(manifest: &Manifest) -> Vec<(String, ChangeStream, Engine)> {
    manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| {
            let engine = match spec.kind {
                ResourceKind::Sqlite => Engine::Sqlite,
                ResourceKind::Postgres if spec.runs_postgres() => Engine::Postgres,
                _ => return None,
            };
            Some((name.clone(), spec.changes.clone()?, engine))
        })
        .collect()
}

/// The runner capability realtime changes need (ADR-0170 §6): `Query` steps with role, claims
/// and parameters.
pub const QUERY_CLAIMS: &str = "query-claims";
/// The first agent release whose runner reports [`QUERY_CLAIMS`] (its dev builds included).
pub const QUERY_CLAIMS_AGENT: &str = "0.2.0";

/// The resources of a manifest whose change stream enables realtime (ADR-0170 §6).
#[must_use]
pub fn realtime_resources(manifest: &Manifest) -> Vec<String> {
    streams_of(manifest)
        .into_iter()
        .filter(|(_, spec, _)| spec.realtime.is_some())
        .map(|(name, ..)| name)
        .collect()
}

/// Whether runner `node` last reported [`QUERY_CLAIMS`].
///
/// # Errors
///
/// A store failure.
pub async fn runner_checks_claims(
    state: &AppState,
    node: Uuid,
) -> Result<bool, crate::store::StoreError> {
    Ok(state
        .runners
        .runner_capabilities()
        .await?
        .into_iter()
        .any(|(id, capabilities)| id == node && capabilities.iter().any(|c| c == QUERY_CLAIMS)))
}

/// The DELETE delivery of each realtime table of a stream (ADR-0170 §2): the manifest's override,
/// else `none` on tables with row-level security and `keys` on tables without. SQLite has no RLS;
/// a table whose rule limits rows to their owner or a scope is private like an RLS table
/// (`none`), `all` is not (`keys`). On PostgreSQL `security` lists the tables with their RLS
/// flag as the instance reports them; a table it does not know (the instance does not run) is
/// treated as private. With every captured table realtime, the tables are those `security`
/// names.
#[must_use]
pub fn realtime_deletes(
    spec: &ChangeStream,
    engine: Engine,
    security: Option<&[(String, bool)]>,
) -> std::collections::BTreeMap<String, &'static str> {
    use opngw_core::manifest::{RealtimeDeletes, RealtimeRule};
    let Some(realtime) = &spec.realtime else {
        return std::collections::BTreeMap::new();
    };
    let listed = spec.realtime_tables().unwrap_or_default();
    let tables: Vec<String> = if listed.is_empty() {
        security
            .unwrap_or_default()
            .iter()
            .map(|(t, _)| t.clone())
            .filter(|t| spec.captures(t))
            .collect()
    } else {
        listed.to_vec()
    };
    tables
        .into_iter()
        .map(|table| {
            let default = match engine {
                Engine::Sqlite => match realtime.rules.get(&table) {
                    Some(RealtimeRule::All) => RealtimeDeletes::Keys,
                    _ => RealtimeDeletes::None,
                },
                Engine::Postgres => match security
                    .unwrap_or_default()
                    .iter()
                    .find(|(t, _)| *t == table)
                {
                    Some((_, false)) => RealtimeDeletes::Keys,
                    _ => RealtimeDeletes::None,
                },
            };
            let mode = realtime.deletes.get(&table).copied().unwrap_or(default);
            (table, mode.as_str())
        })
        .collect()
}

/// The code of a realtime table every subscriber sees every row of (ADR-0170 §2).
pub const NO_ROW_SECURITY: &str = "no_row_security";

/// What a realtime table every subscriber sees every row of is reported with (ADR-0170 §2).
#[must_use]
pub fn no_row_security_message(table: &str) -> String {
    format!("every subscriber sees every row of {table}")
}

/// The realtime tables of a stream every subscriber sees every row of (ADR-0170 §2): on
/// PostgreSQL those `security` (as in [`realtime_deletes`]) reports without row-level security,
/// the grant alone decides; on SQLite those whose rule is `all`. A table `security` does not know
/// is not reported (its RLS is not known yet).
#[must_use]
pub fn realtime_tables_without_row_security(
    spec: &ChangeStream,
    engine: Engine,
    security: Option<&[(String, bool)]>,
) -> Vec<String> {
    use opngw_core::manifest::RealtimeRule;
    let Some(realtime) = &spec.realtime else {
        return Vec::new();
    };
    let listed = spec.realtime_tables().unwrap_or_default();
    let is_realtime = |table: &str| {
        if listed.is_empty() {
            spec.captures(table)
        } else {
            listed.iter().any(|t| t == table)
        }
    };
    match engine {
        Engine::Sqlite => realtime
            .rules
            .iter()
            .filter(|(t, rule)| matches!(rule, RealtimeRule::All) && is_realtime(t))
            .map(|(t, _)| t.clone())
            .collect(),
        Engine::Postgres => security
            .unwrap_or_default()
            .iter()
            .filter(|(t, rls)| !rls && is_realtime(t))
            .map(|(t, _)| t.clone())
            .collect(),
    }
}

/// Where a stream is read.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // one per stream and pass, never in bulk
pub enum Source {
    Sqlite {
        database: Uuid,
        tables: Vec<sqlite::Table>,
    },
    Postgres(postgres::Target),
}

/// The source of a stream; none while the database does not exist or does not run.
///
/// # Errors
///
/// A store failure.
pub async fn open(
    state: &AppState,
    (application, manifest): (Uuid, &Manifest),
    (environment, resource): (&str, &str),
    engine: Engine,
) -> Result<Option<Source>, String> {
    match engine {
        Engine::Sqlite => Ok(state
            .databases
            .app_database(application, environment, resource)
            .await
            .map_err(|e| e.to_string())?
            .map(|d| Source::Sqlite {
                database: d.database_id,
                tables: Vec::new(),
            })),
        Engine::Postgres => {
            Ok(
                postgres::target(state, application, manifest, (environment, resource))
                    .await?
                    .map(Source::Postgres),
            )
        }
    }
}

impl Source {
    /// Keeps the capture current; true when the source lost events (a PostgreSQL slot recreated
    /// after PostgreSQL invalidated it).
    ///
    /// # Errors
    ///
    /// The database failed.
    pub async fn prepare(
        &mut self,
        state: &AppState,
        captures: Captures<'_>,
    ) -> Result<bool, String> {
        match self {
            Self::Sqlite { database, tables } => {
                *tables = sqlite::prepare(state, *database, captures).await?;
                Ok(false)
            }
            Self::Postgres(target) => Ok(postgres::prepare(
                &crate::realtime_changes::HubRunner(state),
                target,
            )
            .await
            .map_err(|e| role_hint(&e))?
                == postgres::Slot::Reset),
        }
    }

    /// Reads the tables without changing anything (SQLite; the API reads with it).
    ///
    /// # Errors
    ///
    /// The database failed.
    pub async fn describe(&mut self, state: &AppState) -> Result<(), String> {
        if let Self::Sqlite { database, tables } = self {
            *tables = sqlite::tables(state, *database).await?;
        }
        Ok(())
    }

    /// Up to `limit` events after `after` and the source's stats.
    ///
    /// # Errors
    ///
    /// The database failed, or the cursor is not of this engine.
    pub async fn read(
        &self,
        state: &AppState,
        (resource, after, limit): (&str, Option<&str>, usize),
        captures: Captures<'_>,
    ) -> Result<Batch, String> {
        match self {
            Self::Sqlite { database, tables } => {
                sqlite::read(
                    state,
                    *database,
                    (resource, after, limit),
                    (tables, captures),
                )
                .await
            }
            Self::Postgres(target) => postgres::read(
                &crate::realtime_changes::HubRunner(state),
                target,
                (resource, after, limit),
                captures,
            )
            .await
            .map_err(|e| role_hint(&e)),
        }
    }

    /// Removes events up to `through` and those older than `older_than_ms`.
    ///
    /// # Errors
    ///
    /// The database failed.
    pub async fn trim(
        &self,
        state: &AppState,
        through: Option<&str>,
        older_than_ms: i64,
    ) -> Result<(), String> {
        match self {
            Self::Sqlite { database, .. } => {
                sqlite::trim(state, *database, through, older_than_ms).await
            }
            Self::Postgres(target) => {
                postgres::trim(
                    &crate::realtime_changes::HubRunner(state),
                    target,
                    through,
                    older_than_ms,
                )
                .await
            }
        }
    }

    /// Removes the capture (the stream was turned off).
    ///
    /// # Errors
    ///
    /// The database failed.
    pub async fn stop(&self, state: &AppState) -> Result<(), String> {
        match self {
            Self::Sqlite { database, .. } => sqlite::stop(state, *database).await,
            Self::Postgres(target) => {
                postgres::stop(&crate::realtime_changes::HubRunner(state), target).await
            }
        }
    }
}

/// An instance started before ADR-0128 has no stream role until its next deployment restarts it.
fn role_hint(error: &str) -> String {
    if error.contains("role") && error.contains("does not exist") {
        format!(
            "{error}; the instance gets the change stream's role when it restarts with its next \
             deployment"
        )
    } else {
        error.to_owned()
    }
}

/// The stream's tables filter as a closure over `schema.table` (PostgreSQL) or the name.
fn captures(spec: &ChangeStream) -> impl Fn(&str) -> bool + Sync + '_ {
    move |table: &str| spec.captures(table)
}

fn now_ms() -> i64 {
    i64::try_from(crate::clock::now().unix_timestamp_nanos() / 1_000_000).unwrap_or_default()
}

/// This control plane, as the holder of stream leases.
static OWNER: LazyLock<String> = LazyLock::new(|| Uuid::new_v4().to_string());

type Key = (Uuid, String, String);

/// Streams with a pass running in this process, and when each last started one.
static RUNNING: LazyLock<Mutex<HashSet<Key>>> = LazyLock::new(Default::default);
static LAST: LazyLock<Mutex<HashMap<Key, Instant>>> = LazyLock::new(Default::default);
static SWEPT: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(Default::default);

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One pass of the hosting loop: a task per due stream of every live deployment; every
/// [`SWEEP`], streams whose resource lost `changes` are stopped.
///
/// # Errors
///
/// A store failure.
pub async fn tick(state: &Arc<AppState>) -> Result<(), String> {
    let live = state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    let sweep = {
        let mut swept = locked(&SWEPT);
        let due = swept.is_none_or(|at| at.elapsed() >= SWEEP);
        if due {
            *swept = Some(Instant::now());
        }
        due
    };
    for d in live {
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            continue;
        };
        let streams = streams_of(&manifest);
        if sweep {
            sweep_environment(state, &d, &manifest, &streams).await;
        }
        for (resource, spec, engine) in streams {
            let key = (d.application_id, d.environment.clone(), resource.clone());
            let pause = match engine {
                Engine::Sqlite => SQLITE_PAUSE,
                Engine::Postgres => POSTGRES_PAUSE,
            };
            if locked(&LAST)
                .get(&key)
                .is_some_and(|at| at.elapsed() < pause)
                || !locked(&RUNNING).insert(key.clone())
            {
                continue;
            }
            locked(&LAST).insert(key.clone(), Instant::now());
            let state = Arc::clone(state);
            let d = d.clone();
            let manifest = manifest.clone();
            tokio::spawn(async move {
                run_stream(&state, &d, &manifest, (&resource, &spec, engine)).await;
                locked(&RUNNING).remove(&key);
            });
        }
    }
    Ok(())
}

/// Stops and forgets the streams of an environment that its live manifest no longer has.
async fn sweep_environment(
    state: &AppState,
    d: &AppDeployment,
    manifest: &Manifest,
    streams: &[(String, ChangeStream, Engine)],
) {
    let Ok(stored) = state
        .runners
        .change_streams(d.application_id, &d.environment)
        .await
    else {
        return;
    };
    let mut keep: Vec<String> = streams.iter().map(|(r, ..)| r.clone()).collect();
    let mut changed = false;
    let gone: Vec<&ChangeStreamState> = stored
        .iter()
        .filter(|s| !keep.contains(&s.resource))
        .collect();
    for s in gone {
        changed = true;
        let engine = if s.engine == "postgres" {
            Engine::Postgres
        } else {
            Engine::Sqlite
        };
        let still_there = manifest.resources.get(&s.resource).is_some_and(|spec| {
            spec.kind
                == match engine {
                    Engine::Sqlite => ResourceKind::Sqlite,
                    Engine::Postgres => ResourceKind::Postgres,
                }
        });
        if !still_there {
            continue;
        }
        let stopped = match open(
            state,
            (d.application_id, manifest),
            (&d.environment, &s.resource),
            engine,
        )
        .await
        {
            Ok(Some(source)) => source.stop(state).await,
            Ok(None) => Err("the database does not run".to_owned()),
            Err(e) => Err(e),
        };
        if stopped.is_ok() {
            let _ = state
                .runners
                .forget_webhooks((d.application_id, &d.environment, &s.resource), &[])
                .await;
        }
        if let Err(error) = stopped {
            tracing::debug!(application = %d.application_id, environment = d.environment, resource = s.resource, error, "cannot stop a change stream yet");
            keep.push(s.resource.clone());
        }
    }
    // Webhooks removed from a stream lose their cursor and history.
    for (resource, spec, _) in streams {
        let names: Vec<String> = spec.webhooks.iter().map(|w| w.name.clone()).collect();
        if let Err(e) = state
            .runners
            .forget_webhooks((d.application_id, &d.environment, resource), &names)
            .await
        {
            tracing::warn!(error = %e, "cannot forget database webhooks");
        }
    }
    if changed
        && let Err(e) = state
            .runners
            .forget_change_streams(d.application_id, &d.environment, &keep)
            .await
    {
        tracing::warn!(error = %e, "cannot forget change streams");
    }
}

/// What a pass found.
#[derive(Debug, Default)]
struct Pass {
    reset: bool,
    batch: Batch,
}

/// One pass of a stream under its lease, with its state recorded.
async fn run_stream(
    state: &AppState,
    d: &AppDeployment,
    manifest: &Manifest,
    (resource, spec, engine): (&str, &ChangeStream, Engine),
) {
    let key = (d.application_id, d.environment.as_str(), resource);
    let until = crate::clock::now() + LEASE;
    match state
        .runners
        .claim_change_stream(key, engine.as_str(), &OWNER, until)
        .await
    {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(error = %e, "cannot lease a change stream");
            return;
        }
    }
    let result = pass(state, d, manifest, (resource, spec, engine)).await;
    let previous = state
        .runners
        .change_streams(d.application_id, &d.environment)
        .await
        .ok()
        .and_then(|all| all.into_iter().find(|s| s.resource == resource));
    let now = crate::clock::now();
    let mut s = previous.unwrap_or_else(|| ChangeStreamState {
        resource: resource.to_owned(),
        engine: engine.as_str().to_owned(),
        status: "starting".into(),
        error: None,
        reset_at: None,
        head: None,
        pending: 0,
        oldest_pending_at: None,
        updated_at: now,
    });
    engine.as_str().clone_into(&mut s.engine);
    s.updated_at = now;
    match result {
        Ok(Some(found)) => {
            s.status = if found.reset { "reset" } else { "active" }.into();
            if found.reset {
                s.reset_at = Some(now);
            }
            s.error = None;
            s.head = found.batch.newest.or(s.head);
            s.pending = found.batch.pending;
            s.oldest_pending_at = found.batch.oldest_ms.and_then(|ms| {
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
            });
        }
        Ok(None) => {
            s.status = "starting".into();
            s.error = Some("the database does not exist or does not run yet".into());
        }
        Err(error) => {
            s.status = "error".into();
            s.error = Some(error.chars().take(MAX_ERROR).collect());
        }
    }
    if let Err(e) = state
        .runners
        .save_change_stream((d.application_id, &d.environment), &s)
        .await
    {
        tracing::warn!(error = %e, "cannot record a change stream");
    }
    if let Err(e) = state.runners.release_change_stream(key, &OWNER).await {
        tracing::warn!(error = %e, "cannot release a change stream");
    }
}

/// Keeps the capture current, trims what the retention lets go and reads the source's stats.
async fn pass(
    state: &AppState,
    d: &AppDeployment,
    manifest: &Manifest,
    (resource, spec, engine): (&str, &ChangeStream, Engine),
) -> Result<Option<Pass>, String> {
    let Some(mut source) = open(
        state,
        (d.application_id, manifest),
        (&d.environment, resource),
        engine,
    )
    .await?
    else {
        return Ok(None);
    };
    let captures = captures(spec);
    let reset = source.prepare(state, &captures).await?;
    if spec.webhooks.is_empty() {
        let retention =
            i64::try_from(spec.retention_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
        source
            .trim(state, None, now_ms().saturating_sub(retention))
            .await?;
    } else {
        let newest = source
            .read(state, (resource, None, 0), &captures)
            .await?
            .newest;
        // Every webhook got what is up to the oldest cursor: the source keeps the rest.
        if let Some(through) = deliver_webhooks(
            state,
            d,
            (resource, spec, engine),
            (&source, &captures),
            newest,
        )
        .await?
        {
            source.trim(state, Some(through.as_str()), 0).await?;
        }
    }
    let batch = source.read(state, (resource, None, 0), &captures).await?;
    Ok(Some(Pass { reset, batch }))
}

/// How long a pass keeps delivering while full batches come back.
const BURST: Duration = Duration::from_mins(5);

/// Milliseconds of an event's `commit_timestamp`.
fn event_ms(event: &Value) -> Option<i64> {
    let at = time::OffsetDateTime::parse(
        event["commit_timestamp"].as_str()?,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()?;
    i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok()
}

fn later(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a > b,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Delivers what the stream's webhooks have not yet got, for up to [`BURST`] while full batches
/// come back, and returns the oldest webhook cursor (what the source may drop up to).
#[allow(clippy::too_many_lines)] // one loop: read, deliver per webhook, record
async fn deliver_webhooks(
    state: &AppState,
    d: &AppDeployment,
    (resource, spec, engine): (&str, &ChangeStream, Engine),
    (source, captures): (&Source, Captures<'_>),
    newest: Option<String>,
) -> Result<Option<String>, String> {
    let stream = (d.application_id, d.environment.as_str(), resource);
    let stored = state
        .runners
        .webhook_states(stream)
        .await
        .map_err(|e| e.to_string())?;
    let mut states: Vec<(&DatabaseWebhook, WebhookState)> = Vec::new();
    for webhook in &spec.webhooks {
        let s = if let Some(s) = stored.iter().find(|s| s.webhook == webhook.name) {
            s.clone()
        } else {
            // A new webhook starts at the stream's newest event.
            let s = WebhookState::new(&webhook.name, newest.clone());
            state
                .runners
                .save_webhook_state(stream, &s)
                .await
                .map_err(|e| e.to_string())?;
            s
        };
        states.push((webhook, s));
    }
    let retention = i64::try_from(spec.retention_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
    let started = Instant::now();
    loop {
        let now = crate::clock::now();
        let due: Vec<usize> = (0..states.len())
            .filter(|&i| states[i].1.next_attempt_at.is_none_or(|at| at <= now))
            .collect();
        if due.is_empty() {
            break;
        }
        // From the oldest cursor of the due webhooks: None (from the start) is the oldest.
        let after = due
            .iter()
            .map(|&i| states[i].1.cursor.clone())
            .min_by(|a, b| match (a, b) {
                (None, _) => std::cmp::Ordering::Less,
                (_, None) => std::cmp::Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(b),
            })
            .flatten();
        let batch = source
            .read(state, (resource, after.as_deref(), READ_LIMIT), captures)
            .await?;
        let Some(last) = batch.last.clone() else {
            break;
        };
        let cutoff = now_ms().saturating_sub(retention);
        for &i in &due {
            let (webhook, s) = &mut states[i];
            let webhook: &DatabaseWebhook = webhook;
            if !later(Some(&last), s.cursor.as_deref()) {
                continue;
            }
            let fresh: Vec<&Value> = batch
                .events
                .iter()
                .filter(|e| later(e["cursor"].as_str(), s.cursor.as_deref()))
                .collect();
            let matching: Vec<Value> = fresh
                .iter()
                .filter(|e| webhooks::matches(webhook, e))
                .map(|e| (*e).clone())
                .collect();
            let first = matching
                .first()
                .and_then(|e| e["cursor"].as_str().map(str::to_owned));
            let begun = crate::clock::now();
            let timer = Instant::now();
            let result = if matching.is_empty() {
                Ok(())
            } else {
                webhooks::deliver(state, d, (resource, webhook), &matching).await
            };
            let record = |status: &str,
                          events: usize,
                          (first, last): (Option<String>, Option<String>),
                          error: Option<String>| {
                ChangeWebhookDelivery {
                    id: 0,
                    webhook: webhook.name.clone(),
                    started_at: begun,
                    duration_ms: u64::try_from(timer.elapsed().as_millis()).unwrap_or(u64::MAX),
                    events: events as u64,
                    status: status.to_owned(),
                    first_cursor: first,
                    last_cursor: last,
                    error,
                }
            };
            let mut deliveries = Vec::new();
            match result {
                Ok(()) => {
                    if !matching.is_empty() {
                        s.delivered += matching.len() as u64;
                        s.last_delivery_at = Some(crate::clock::now());
                        deliveries.push(record(
                            "delivered",
                            matching.len(),
                            (
                                first,
                                matching
                                    .last()
                                    .and_then(|e| e["cursor"].as_str().map(str::to_owned)),
                            ),
                            None,
                        ));
                    }
                    s.cursor = Some(last.clone());
                    s.attempts = 0;
                    s.next_attempt_at = None;
                    s.last_error = None;
                }
                Err(error) => {
                    let error: String = error.chars().take(MAX_ERROR).collect();
                    s.attempts = s.attempts.saturating_add(1);
                    s.next_attempt_at = Some(crate::clock::now() + webhooks::backoff(s.attempts));
                    s.last_error = Some(error.clone());
                    deliveries.push(record("failed", matching.len(), (first, None), Some(error)));
                    // Events past the retention are not kept for a failing target.
                    let expired: Vec<&Value> = fresh
                        .iter()
                        .copied()
                        .take_while(|e| event_ms(e).is_some_and(|ms| ms < cutoff))
                        .collect();
                    if let Some(through) = expired.last().and_then(|e| e["cursor"].as_str()) {
                        let dropped: Vec<&&Value> = expired
                            .iter()
                            .filter(|e| webhooks::matches(webhook, e))
                            .collect();
                        s.dropped += dropped.len() as u64;
                        s.cursor = Some(through.to_owned());
                        deliveries.push(record(
                            "dropped",
                            dropped.len(),
                            (
                                dropped
                                    .first()
                                    .and_then(|e| e["cursor"].as_str().map(str::to_owned)),
                                Some(through.to_owned()),
                            ),
                            Some("older than the stream's retention".into()),
                        ));
                    }
                }
            }
            for delivery in deliveries {
                if let Err(e) = state
                    .runners
                    .record_webhook_delivery(stream, &delivery)
                    .await
                {
                    tracing::warn!(error = %e, "cannot record a webhook delivery");
                }
            }
            if let Err(e) = state.runners.save_webhook_state(stream, s).await {
                tracing::warn!(error = %e, "cannot record a webhook");
            }
        }
        if batch.last == batch.newest || started.elapsed() >= BURST {
            break;
        }
        // Keep the lease while the burst goes on.
        let until = crate::clock::now() + LEASE;
        if !state
            .runners
            .claim_change_stream(stream, engine.as_str(), &OWNER, until)
            .await
            .unwrap_or(false)
        {
            break;
        }
    }
    // The source keeps everything after the oldest cursor.
    Ok(states
        .iter()
        .map(|(_, s)| s.cursor.clone())
        .min_by(|a, b| match (a, b) {
            (None, _) => std::cmp::Ordering::Less,
            (_, None) => std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => a.cmp(b),
        })
        .flatten())
}

/// Why the API could not read a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// No such resource with `changes` in the live deployment.
    NotFound,
    /// The database does not exist or does not run.
    NotRunning,
    /// The cursor is not one of the stream's.
    Invalid(String),
    Unavailable(String),
}

/// Events of a stream for the API (ADR-0128 §7): up to `limit` after `after`, without
/// consuming or changing anything.
///
/// # Errors
///
/// See [`ReadError`].
pub async fn read_events(
    state: &AppState,
    (application, manifest): (Uuid, &Manifest),
    (environment, resource): (&str, &str),
    (after, limit): (Option<&str>, usize),
) -> Result<Batch, ReadError> {
    let (_, spec, engine) = streams_of(manifest)
        .into_iter()
        .find(|(r, ..)| r == resource)
        .ok_or(ReadError::NotFound)?;
    if let Some(cursor) = after {
        let valid = match engine {
            Engine::Sqlite => sqlite::parse_cursor(cursor).is_some(),
            Engine::Postgres => postgres::parse_cursor(cursor).is_some(),
        };
        if !valid {
            return Err(ReadError::Invalid(format!(
                "not a cursor of this {} stream",
                engine.as_str()
            )));
        }
    }
    let mut source = open(
        state,
        (application, manifest),
        (environment, resource),
        engine,
    )
    .await
    .map_err(ReadError::Unavailable)?
    .ok_or(ReadError::NotRunning)?;
    source
        .describe(state)
        .await
        .map_err(ReadError::Unavailable)?;
    source
        .read(state, (resource, after, limit), &captures(&spec))
        .await
        .map_err(ReadError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-0170 §2: DELETE delivery follows the table's RLS (SQLite: its rule) unless the
    /// manifest overrides it; an unknown table is private.
    #[test]
    fn realtime_deletes_follow_row_security() {
        use opngw_core::manifest::{RealtimeChanges, RealtimeDeletes, RealtimeRule};
        let stream = |realtime: RealtimeChanges| ChangeStream {
            realtime: Some(realtime),
            ..ChangeStream::default()
        };
        let pg = stream(RealtimeChanges {
            deletes: [("public.c".to_owned(), RealtimeDeletes::None)].into(),
            ..RealtimeChanges::default()
        });
        let security = [
            ("public.a".to_owned(), true),
            ("public.b".to_owned(), false),
            ("public.c".to_owned(), false),
        ];
        let deletes = realtime_deletes(&pg, Engine::Postgres, Some(&security));
        assert_eq!(
            deletes.into_iter().collect::<Vec<_>>(),
            vec![
                ("public.a".to_owned(), "none"),
                ("public.b".to_owned(), "keys"),
                ("public.c".to_owned(), "none"),
            ]
        );
        let listed = stream(RealtimeChanges {
            tables: vec!["public.b".into()],
            ..RealtimeChanges::default()
        });
        assert_eq!(
            realtime_deletes(&listed, Engine::Postgres, None)["public.b"],
            "none"
        );
        let sqlite = stream(RealtimeChanges {
            tables: vec!["notes".into(), "posts".into()],
            rules: [
                ("notes".to_owned(), RealtimeRule::Owner("user_id".into())),
                ("posts".to_owned(), RealtimeRule::All),
            ]
            .into(),
            ..RealtimeChanges::default()
        });
        let deletes = realtime_deletes(&sqlite, Engine::Sqlite, None);
        assert_eq!((deletes["notes"], deletes["posts"]), ("none", "keys"));
        assert!(realtime_deletes(&ChangeStream::default(), Engine::Sqlite, None).is_empty());
    }

    #[test]
    fn events_have_supabase_names_and_a_size_limit() {
        let mut record = Map::new();
        record.insert("id".into(), json!(1));
        let e = event(
            ("db", "sqlite", "0000000000000001"),
            (ChangeType::Insert, "main", "orders"),
            0,
            (Some(record.clone()), Some(record.clone()), None),
        );
        assert_eq!(e["id"], "db:0000000000000001");
        assert_eq!(e["commit_timestamp"], "1970-01-01T00:00:00.000Z");
        assert_eq!(e["record"], json!({ "id": 1 }));
        assert!(e.get("too_large").is_none());
        record.insert("big".into(), json!("x".repeat(MAX_EVENT)));
        let e = event(
            ("db", "sqlite", "0000000000000002"),
            (ChangeType::Update, "main", "orders"),
            0,
            (None, Some(record.clone()), Some(record)),
        );
        assert_eq!(e["record"], Value::Null);
        assert_eq!(e["too_large"], true);
    }

    #[test]
    fn large_integers_become_strings() {
        assert_eq!(
            safe_integer(json!(9_007_199_254_740_991_i64)),
            json!(9_007_199_254_740_991_i64)
        );
        assert_eq!(
            safe_integer(json!(9_007_199_254_740_992_i64)),
            json!("9007199254740992")
        );
        assert_eq!(
            safe_integer(json!(-9_007_199_254_740_992_i64)),
            json!("-9007199254740992")
        );
        assert_eq!(safe_integer(json!(u64::MAX)), json!(u64::MAX.to_string()));
        assert_eq!(safe_integer(json!(1.5)), json!(1.5));
        assert_eq!(iso_ms(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    }

    #[test]
    fn streams_come_from_the_manifest() {
        let manifest = opngw_core::manifest::parse(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  db: { kind: postgres, changes: true }\n  local: { kind: sqlite, changes: { tables: [orders] } }\n  plain: { kind: sqlite }\n",
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let streams = streams_of(&manifest);
        assert_eq!(streams.len(), 2);
        assert_eq!(streams[0].0, "db");
        assert_eq!(streams[0].2, Engine::Postgres);
        assert_eq!(streams[1].2, Engine::Sqlite);
        assert!(captures(&streams[1].1)("orders"));
        assert!(!captures(&streams[1].1)("users"));
    }
}
