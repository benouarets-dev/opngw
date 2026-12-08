//! The realtime tail of a stream (ADR-0170 §5): per stream with realtime on, one task reads the
//! stream after its own cursor and fans the events out to the subscribers of this process.
//! SQLite is read from `opngw_changes` (reads never consume; a trim by the webhook pump or the
//! retention past the tail's cursor is a reset), PostgreSQL from the slot `opngw_realtime`
//! (peeked, fanned out, then advanced), which the tail creates and drops; an invalidated slot is
//! a reset. A reset sends `refetch {reason: reset}` to the stream's subscribers.
//!
//! The tail runs under a lease in `database_realtime_tails` (30 s, renewed every pass and kept
//! between passes: the sockets are in the holder's process) and only on control planes with a
//! realtime listener (`[realtime] listen`). It reads ADR-0128's events with ADR-0128's code
//! ([`crate::changes`]), only with another slot.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use opngw_core::manifest::{ChangeStream, Manifest};
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use super::CHECK_LAG_MS;
use super::check::{Checker, HubRunner, Limits, PgTarget, fan_out};
use super::subscribers::{CloseReason, Hub, StreamKey};
use crate::api::AppState;
use crate::changes::postgres::Slot;
use crate::changes::{Batch, Engine, READ_LIMIT, Source};
use crate::store::{ChangeStore, RealtimeTailState};

/// How long a pass holds a tail.
pub const LEASE: Duration = Duration::from_secs(30);
/// Poll intervals while a stream has subscribers (§5): SQLite costs a request to the database
/// node, PostgreSQL a statement through the runner.
pub const SQLITE_POLL: Duration = Duration::from_millis(500);
pub const POSTGRES_POLL: Duration = Duration::from_secs(1);
/// Poll interval without subscribers: the cursor only follows the head (and the slot is
/// advanced).
pub const IDLE_POLL: Duration = Duration::from_secs(10);
/// How often the loop looks for due tails.
const TICK: Duration = Duration::from_millis(250);
/// How often tails whose stream turned realtime off are stopped.
const SWEEP: Duration = Duration::from_secs(30);
/// Longest error kept in a tail's state.
const MAX_ERROR: usize = 4096;

/// Where a tail reads.
#[async_trait]
pub trait Feed: Send {
    /// Keeps the source ready: [`Slot::Reset`] when it lost events, [`Slot::Created`] when it
    /// was (re)created.
    async fn prepare(&mut self) -> Result<Slot, String>;
    /// Up to `limit` events after `after` and the source's stats (ADR-0128's read).
    async fn read(&self, after: Option<&str>, limit: usize) -> Result<Batch, String>;
    /// The tail is through `cursor`: the source may let go of what is before it.
    async fn advance(&self, cursor: &str) -> Result<(), String>;
}

/// A stream's source as a tail reads it.
struct SourceFeed<'a> {
    state: &'a AppState,
    resource: &'a str,
    spec: &'a ChangeStream,
    source: Source,
}

#[async_trait]
impl Feed for SourceFeed<'_> {
    async fn prepare(&mut self) -> Result<Slot, String> {
        match &self.source {
            Source::Sqlite { .. } => {
                // The pump keeps the triggers; the tail only reads the tables' keys.
                self.source.describe(self.state).await?;
                Ok(Slot::Ready)
            }
            Source::Postgres(target) => {
                crate::changes::postgres::prepare(&HubRunner(self.state), target).await
            }
        }
    }

    async fn read(&self, after: Option<&str>, limit: usize) -> Result<Batch, String> {
        let spec = self.spec;
        let captures = move |table: &str| spec.captures(table);
        self.source
            .read(self.state, (self.resource, after, limit), &captures)
            .await
    }

    async fn advance(&self, cursor: &str) -> Result<(), String> {
        match &self.source {
            Source::Sqlite { .. } => Ok(()),
            Source::Postgres(target) => {
                crate::changes::postgres::trim(&HubRunner(self.state), target, Some(cursor), 0)
                    .await
            }
        }
    }
}

/// A tail: its stream, the tenant (for the lease row) and who holds it.
#[derive(Debug, Clone)]
pub struct Tail {
    pub stream: StreamKey,
    pub tenant: Uuid,
    pub engine: Engine,
    pub holder: String,
}

/// What a tail remembers between passes in this process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Memory {
    /// Since when (hub clock, Unix ms) the checks have not caught up with what was read.
    pub behind_since: Option<i64>,
}

/// What a pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Another control plane holds the tail.
    Elsewhere,
    /// The state recorded: status and cursor.
    Ran {
        status: &'static str,
        cursor: Option<String>,
        sent: usize,
    },
}

/// Whether a SQLite reader at `cursor` lost events: the log's oldest event is more than one
/// after it (a trim went past it), or its newest is before it (the log was recreated).
pub(crate) fn sqlite_lost(cursor: &str, batch: &Batch) -> bool {
    use crate::changes::sqlite::parse_cursor;
    let Some(at) = parse_cursor(cursor) else {
        return true;
    };
    batch
        .oldest
        .as_deref()
        .and_then(parse_cursor)
        .is_some_and(|oldest| oldest > at + 1)
        || batch
            .newest
            .as_deref()
            .and_then(parse_cursor)
            .is_some_and(|newest| newest < at)
}

/// One pass of a tail under its lease: keeps the source ready, reads after the tail's cursor,
/// fans out (or, without subscribers, only follows the head), advances the source and records
/// where the tail stands.
///
/// # Errors
///
/// The store failed (the source's failures are recorded as the tail's `error`).
pub async fn pass(
    store: &dyn ChangeStore,
    hub: &Hub,
    (tail, memory): (&Tail, &mut Memory),
    feed: &mut dyn Feed,
    (spec, checker, limits): (&ChangeStream, Checker<'_>, Limits),
) -> Result<Outcome, String> {
    let (application, environment, resource) = &tail.stream;
    let key = (*application, environment.as_str(), resource.as_str());
    let until = crate::clock::now() + LEASE;
    let Some(state) = store
        .claim_realtime_tail(key, tail.tenant, &tail.holder, until)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(Outcome::Elsewhere);
    };
    let mut cursor = state.cursor;
    let mut sent = 0;
    let result: Result<&'static str, String> = async {
        let mut status = "active";
        let reset = |status: &mut &'static str, cursor: &mut Option<String>| {
            *status = "reset";
            *cursor = None;
            hub.notify_stream(&tail.stream, "refetch", &json!({ "reason": "reset" }));
        };
        match feed.prepare().await? {
            Slot::Reset => reset(&mut status, &mut cursor),
            // A slot that had to be created while the tail had a cursor lost what was between.
            Slot::Created if cursor.is_some() => reset(&mut status, &mut cursor),
            Slot::Created | Slot::Ready => {}
        }
        let subscribed = hub.has_subscribers(&tail.stream);
        let limit = if subscribed && cursor.is_some() {
            READ_LIMIT
        } else {
            0
        };
        let batch = feed.read(cursor.as_deref(), limit).await?;
        match cursor.clone() {
            // A new tail (or one after a reset) starts live at the head.
            None => cursor.clone_from(&batch.newest),
            Some(at) if tail.engine == Engine::Sqlite && sqlite_lost(&at, &batch) => {
                reset(&mut status, &mut cursor);
                cursor.clone_from(&batch.newest);
            }
            Some(_) if !subscribed => {
                memory.behind_since = None;
                if batch.newest.is_some() {
                    cursor.clone_from(&batch.newest);
                }
            }
            Some(_) => {
                let out = fan_out(hub, &tail.stream, spec, checker, &batch.events, limits).await;
                sent = out.sent;
                if let Some(error) = out.error {
                    cursor = batch.last.clone().or(cursor.take());
                    return Err(error);
                }
                if out.complete {
                    memory.behind_since = None;
                    cursor = batch.last.clone().or(cursor.take());
                } else {
                    let now = hub.now_ms();
                    let since = *memory.behind_since.get_or_insert(now);
                    if now - since >= CHECK_LAG_MS {
                        // Too far behind the head: its subscribers are told and closed, the
                        // tail continues from there.
                        hub.close_stream(&tail.stream, CloseReason::ChecksBehind);
                        memory.behind_since = None;
                        cursor = batch.last.clone().or(cursor.take());
                    } else {
                        cursor = out.through.or(cursor.take());
                    }
                }
            }
        }
        if let Some(at) = &cursor {
            feed.advance(at).await?;
        }
        Ok(status)
    }
    .await;
    let (status, error) = match result {
        Ok(status) => (status, None),
        Err(error) => (
            "error",
            Some(error.chars().take(MAX_ERROR).collect::<String>()),
        ),
    };
    store
        .save_realtime_tail(
            key,
            &tail.holder,
            (status, error.as_deref(), cursor.as_deref()),
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(Outcome::Ran {
        status,
        cursor,
        sent,
    })
}

/// This control plane, as the holder of tail leases.
static HOLDER: LazyLock<String> = LazyLock::new(|| Uuid::new_v4().to_string());

#[derive(Debug, Default)]
struct Local {
    running: HashSet<StreamKey>,
    /// When each tail last started a pass (hub clock, ms) and what it remembers.
    last: HashMap<StreamKey, (i64, Memory)>,
    swept: Option<i64>,
}

static LOCAL: LazyLock<Mutex<Local>> = LazyLock::new(Default::default);

fn local() -> std::sync::MutexGuard<'static, Local> {
    LOCAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The realtime tails' loop; does nothing on control planes without a realtime listener.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    if state.realtime.config.listen.is_none() {
        return;
    }
    loop {
        if let Err(error) = tick(&state).await {
            tracing::warn!(error, "realtime changes pass failed");
        }
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => return,
        }
    }
}

/// One round: a task per due tail of every live deployment's realtime streams; every
/// [`SWEEP`], tails whose stream no longer has realtime on are stopped.
///
/// # Errors
///
/// A store failure.
pub async fn tick(state: &Arc<AppState>) -> Result<(), String> {
    let hub = &state.realtime.changes;
    hub.sweep();
    let now = hub.now_ms();
    let live = state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    let sweep = {
        let mut l = local();
        let due = l.swept.is_none_or(|at| now - at >= millis(SWEEP));
        if due {
            l.swept = Some(now);
        }
        due
    };
    for d in live {
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            continue;
        };
        let streams: Vec<(String, ChangeStream, Engine)> = crate::changes::streams_of(&manifest)
            .into_iter()
            .filter(|(_, spec, _)| spec.realtime.is_some())
            .collect();
        if sweep {
            stop_others(state, &d, &manifest, &streams).await;
        }
        for (resource, spec, engine) in streams {
            let stream = (d.application_id, d.environment.clone(), resource.clone());
            let every = match (hub.has_subscribers(&stream), engine) {
                (false, _) => IDLE_POLL,
                (true, Engine::Sqlite) => SQLITE_POLL,
                (true, Engine::Postgres) => POSTGRES_POLL,
            };
            let memory = {
                let mut l = local();
                let due = l
                    .last
                    .get(&stream)
                    .is_none_or(|(at, _)| now - at >= millis(every));
                if !due || !l.running.insert(stream.clone()) {
                    continue;
                }
                let memory = l
                    .last
                    .get(&stream)
                    .map_or_else(Memory::default, |(_, m)| *m);
                l.last.insert(stream.clone(), (now, memory));
                memory
            };
            let state = Arc::clone(state);
            let manifest = manifest.clone();
            let tail = Tail {
                stream: stream.clone(),
                tenant: d.tenant_id,
                engine,
                holder: HOLDER.clone(),
            };
            tokio::spawn(async move {
                let memory = run_tail(&state, &manifest, &tail, &spec, memory).await;
                let mut l = local();
                l.running.remove(&tail.stream);
                if let Some(entry) = l.last.get_mut(&tail.stream) {
                    entry.1 = memory;
                }
            });
        }
    }
    Ok(())
}

/// One pass of a tail with the stream's source and checks.
async fn run_tail(
    state: &AppState,
    manifest: &Manifest,
    tail: &Tail,
    spec: &ChangeStream,
    mut memory: Memory,
) -> Memory {
    let (application, environment, resource) = &tail.stream;
    let source = match crate::changes::open(
        state,
        (*application, manifest),
        (environment, resource),
        tail.engine,
    )
    .await
    {
        Ok(source) => source,
        Err(error) => {
            tracing::warn!(error, "cannot open a realtime tail's source");
            return memory;
        }
    };
    let Some(source) = source else {
        // The database does not run (yet): recorded, nothing read.
        let key = (*application, environment.as_str(), resource.as_str());
        let until = crate::clock::now() + LEASE;
        if let Ok(Some(s)) = state
            .runners
            .claim_realtime_tail(key, tail.tenant, &tail.holder, until)
            .await
        {
            let _ = state
                .runners
                .save_realtime_tail(
                    key,
                    &tail.holder,
                    (
                        "starting",
                        Some("the database does not exist or does not run yet"),
                        s.cursor.as_deref(),
                    ),
                )
                .await;
        }
        return memory;
    };
    let runner = HubRunner(state);
    let (source, target) = match source {
        Source::Postgres(target) => (
            Source::Postgres(target.realtime()),
            Some(PgTarget::of(&target)),
        ),
        sqlite @ Source::Sqlite { .. } => (sqlite, None),
    };
    let checker = match &target {
        Some(target) => Checker::Postgres {
            runner: &runner,
            target,
        },
        None => Checker::Sqlite,
    };
    let mut feed = SourceFeed {
        state,
        resource,
        spec,
        source,
    };
    let stores: &dyn ChangeStore = &*state.runners;
    if let Err(error) = pass(
        stores,
        &state.realtime.changes,
        (tail, &mut memory),
        &mut feed,
        (spec, checker, Limits::default()),
    )
    .await
    {
        tracing::warn!(error, "cannot record a realtime tail");
    }
    memory
}

/// Stops the tails of an environment whose stream no longer has realtime on: their subscribers
/// are closed, the PostgreSQL slot `opngw_realtime` is dropped (it would hold WAL) and the tail
/// is forgotten.
async fn stop_others(
    state: &AppState,
    d: &crate::store::AppDeployment,
    manifest: &Manifest,
    streams: &[(String, ChangeStream, Engine)],
) {
    let Ok(stored) = state
        .runners
        .realtime_tails(d.application_id, &d.environment)
        .await
    else {
        return;
    };
    let mut keep: Vec<String> = streams.iter().map(|(r, ..)| r.clone()).collect();
    let gone: Vec<&RealtimeTailState> = stored
        .iter()
        .filter(|t| !keep.contains(&t.resource))
        .collect();
    let changed = !gone.is_empty();
    for tail in gone {
        let stream = (
            d.application_id,
            d.environment.clone(),
            tail.resource.clone(),
        );
        state
            .realtime
            .changes
            .close_stream(&stream, CloseReason::Unavailable);
        let postgres = manifest
            .resources
            .get(&tail.resource)
            .is_some_and(|r| r.kind == opngw_core::manifest::ResourceKind::Postgres);
        if !postgres {
            continue;
        }
        let dropped = match crate::changes::postgres::target(
            state,
            d.application_id,
            manifest,
            (&d.environment, &tail.resource),
        )
        .await
        {
            Ok(Some(target)) => {
                crate::changes::postgres::stop(&HubRunner(state), &target.realtime()).await
            }
            Ok(None) => Err("the database does not run".to_owned()),
            Err(e) => Err(e),
        };
        if let Err(error) = dropped {
            tracing::debug!(
                resource = tail.resource,
                error,
                "cannot drop a realtime slot yet"
            );
            keep.push(tail.resource.clone());
        }
    }
    if changed
        && let Err(e) = state
            .runners
            .forget_realtime_tails(d.application_id, &d.environment, &keep)
            .await
    {
        tracing::warn!(error = %e, "cannot forget realtime tails");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::sqlite::cursor;

    #[test]
    fn a_sqlite_tail_notices_lost_events() {
        let batch = |oldest: Option<i64>, newest: Option<i64>| Batch {
            oldest: oldest.map(cursor),
            newest: newest.map(cursor),
            ..Batch::default()
        };
        assert!(!sqlite_lost(&cursor(10), &batch(Some(11), Some(20))));
        assert!(!sqlite_lost(&cursor(10), &batch(Some(3), Some(20))));
        assert!(
            !sqlite_lost(&cursor(10), &batch(None, None)),
            "an empty log"
        );
        assert!(
            sqlite_lost(&cursor(10), &batch(Some(12), Some(20))),
            "trimmed past it"
        );
        assert!(
            sqlite_lost(&cursor(10), &batch(Some(1), Some(4))),
            "the log was recreated"
        );
        assert!(sqlite_lost("not a cursor", &batch(None, None)));
    }
}
