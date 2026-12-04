//! Queues (ADR-0090): the dispatcher that delivers batches to push consumers, and the queue
//! database's statements the API uses. The hosting loop calls [`tick`] every pass. Per
//! environment with queues it sends one request to the environment's queue database (settings,
//! retention, dead messages, the state of every queue); a queue whose consumer is due gets a
//! delivery task, which leases a batch, calls the consumer through its runner
//! (`POST /.opngw/v1/queue`, ADR-0087's invocation path) and settles the answer, as long as
//! batches are due.
//!
//! Besides that pass, a send pushes (ADR-0090 addendum): the API's sends and redrives, and the
//! runners' `QueueSent` (their bindings proxy sent messages), go to [`Signals`]; a listener per
//! control plane looks at that environment's queues at once, and wakes itself when a waiting
//! batch's `max_wait` ends. The pass stays as the fallback.
//!
//! The statements mirror opngw-agent's bindings proxy (`bindings_rpc/queue.rs`), which sends,
//! pulls and settles with the same schema.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use opngw_core::manifest::{Manifest, QueueConsumer, QueueSettings, ResourceKind};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{AppDeployment, QueueDelivery};

/// Path of a queue batch.
pub const QUEUE_PATH: &str = "/.opngw/v1/queue";
/// The longest a consumer may take for a batch.
pub const DELIVERY_TIMEOUT: Duration = Duration::from_mins(15);
/// Most bytes of message bodies per batch (the invocation carries at most 1 MiB, bytes travel in
/// base64).
const BATCH_BYTES: i64 = 640 << 10;
/// How long a delivery task keeps delivering due batches before it leaves the rest to the next
/// pass.
const BURST: Duration = Duration::from_mins(5);
/// A request to the database node.
const QUERY_TIMEOUT: Duration = Duration::from_secs(40);
/// Largest answer of the database node.
const MAX_ANSWER: usize = 48 << 20;

/// Statements that create the queue database's tables (version 1; as the bindings proxy).
pub const SCHEMA: [&str; 6] = [
    "CREATE TABLE IF NOT EXISTS opngw_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "INSERT OR IGNORE INTO opngw_meta (name, value) VALUES ('schema', 'queues/1')",
    "CREATE TABLE IF NOT EXISTS queues (name TEXT PRIMARY KEY, retries INTEGER NOT NULL DEFAULT 3, retry_delay_ms INTEGER NOT NULL DEFAULT 0, delivery_delay_ms INTEGER NOT NULL DEFAULT 0, retention_ms INTEGER NOT NULL DEFAULT 345600000, dead_letter TEXT)",
    "CREATE TABLE IF NOT EXISTS messages (seq INTEGER PRIMARY KEY, queue TEXT NOT NULL, id TEXT NOT NULL UNIQUE, body BLOB NOT NULL, content_type TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, enqueued_at INTEGER NOT NULL, visible_at INTEGER NOT NULL, lease TEXT, lease_until INTEGER, dead INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS messages_queue ON messages (queue, dead, visible_at)",
    "CREATE INDEX IF NOT EXISTS messages_lease ON messages (lease) WHERE lease IS NOT NULL",
];

/// Writes a queue's settings: ?1 name, ?2 retries, ?3 retry delay, ?4 delivery delay,
/// ?5 retention (milliseconds), ?6 dead-letter queue.
const SETTINGS: &str = "INSERT INTO queues (name, retries, retry_delay_ms, delivery_delay_ms, retention_ms, dead_letter) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (name) DO UPDATE SET retries = excluded.retries, retry_delay_ms = excluded.retry_delay_ms, delivery_delay_ms = excluded.delivery_delay_ms, retention_ms = excluded.retention_ms, dead_letter = excluded.dead_letter";
/// Deletes the messages of queue ?1 sent before ?2 minus its retention.
const RETENTION: &str = "DELETE FROM messages WHERE queue = ?1 AND enqueued_at < ?2 - coalesce((SELECT retention_ms FROM queues WHERE name = ?1), 345600000)";
/// Marks the messages of queue ?1 dead whose lease ran out at ?2 after their last attempt.
const EXPIRE: &str = "UPDATE messages SET dead = 1, lease = NULL, lease_until = NULL WHERE queue = ?1 AND dead = 0 AND lease_until IS NOT NULL AND lease_until <= ?2 AND attempts > coalesce((SELECT retries FROM queues WHERE name = ?1), 3)";
/// Moves the dead messages of queue ?1 to its dead-letter queue (visible at ?2), or deletes
/// them without one.
const BURY: [&str; 2] = [
    "UPDATE messages SET queue = (SELECT dead_letter FROM queues WHERE name = ?1), dead = 0, attempts = 0, lease = NULL, lease_until = NULL, visible_at = ?2 WHERE queue = ?1 AND dead = 1 AND (SELECT dead_letter FROM queues WHERE name = ?1) IS NOT NULL",
    "DELETE FROM messages WHERE queue = ?1 AND dead = 1 AND (SELECT dead_letter FROM queues WHERE name = ?1) IS NULL",
];
/// The statements of [`BURY`] for queue `name` at `now`.
fn bury(name: &str, now: i64) -> [Value; 2] {
    [
        json!({ "sql": BURY[0], "params": [name, now] }),
        json!({ "sql": BURY[1], "params": [name] }),
    ]
}

/// The state of every queue at ?1.
const STATE: &str = "SELECT queue, \
    sum(CASE WHEN dead = 0 AND visible_at <= ?1 AND (lease_until IS NULL OR lease_until <= ?1) THEN 1 ELSE 0 END), \
    min(CASE WHEN dead = 0 AND visible_at <= ?1 AND (lease_until IS NULL OR lease_until <= ?1) THEN visible_at END), \
    count(DISTINCT CASE WHEN lease_until > ?1 THEN lease END), \
    sum(CASE WHEN lease_until > ?1 THEN 1 ELSE 0 END), \
    sum(CASE WHEN dead = 0 AND visible_at > ?1 THEN 1 ELSE 0 END), \
    count(*), sum(length(body)), min(enqueued_at) \
    FROM messages GROUP BY queue";
/// Leases a batch of queue ?1 at ?2 as ?3 until ?4: up to ?5 visible messages in the order they
/// were sent, at most ?6 bytes of bodies (at least one message), while the queue has fewer than
/// ?7 open leases.
const LEASE: &str = "UPDATE messages SET lease = ?3, lease_until = ?4, attempts = attempts + 1 WHERE seq IN (SELECT seq FROM (SELECT seq, sum(length(body)) OVER (ORDER BY seq) AS total, row_number() OVER (ORDER BY seq) AS n FROM messages WHERE queue = ?1 AND dead = 0 AND visible_at <= ?2 AND (lease_until IS NULL OR lease_until <= ?2) ORDER BY seq LIMIT ?5) WHERE n = 1 OR total <= ?6) AND (SELECT count(DISTINCT lease) FROM messages WHERE queue = ?1 AND lease_until > ?2) < ?7";
/// The messages of lease ?1.
const LEASED: &str = "SELECT id, body, content_type, attempts, enqueued_at FROM messages WHERE lease = ?1 ORDER BY seq";
/// Deletes the messages `json_each(?3)` (ids) of queue ?1 that still hold lease ?2.
const ACK: &str = "DELETE FROM messages WHERE queue = ?1 AND lease = ?2 AND id IN (SELECT value FROM json_each(?3))";
/// Makes the messages `json_each(?4)` (`{"id", "delay_ms"}`) of queue ?1 under lease ?2 visible
/// again at ?3 plus their delay (else the retry delay); dead after their last attempt.
const RETRY: &str = "UPDATE messages SET lease = NULL, lease_until = NULL, visible_at = ?3 + coalesce(j.value ->> '$.delay_ms', (SELECT retry_delay_ms FROM queues WHERE name = ?1), 0), dead = (messages.attempts > coalesce((SELECT retries FROM queues WHERE name = ?1), 3)) FROM json_each(?4) AS j WHERE messages.queue = ?1 AND messages.lease = ?2 AND messages.id = j.value ->> '$.id'";
/// Moves the messages of queue ?2 (a dead-letter queue) that are not in flight at ?3 to queue ?1,
/// visible at ?3 with no attempts: those with the ids `json_each(?4)`, or all when ?4 is null.
const REDRIVE: &str = "UPDATE messages SET queue = ?1, dead = 0, attempts = 0, lease = NULL, lease_until = NULL, visible_at = ?3 WHERE queue = ?2 AND (lease_until IS NULL OR lease_until <= ?3) AND (?4 IS NULL OR id IN (SELECT value FROM json_each(?4)))";
/// The visible backlog of queue ?1 at ?2 and since when its oldest message is visible.
const READY: &str = "SELECT count(*), min(visible_at) FROM messages WHERE queue = ?1 AND dead = 0 AND visible_at <= ?2 AND (lease_until IS NULL OR lease_until <= ?2)";

/// The state of one queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueState {
    /// Messages that can be delivered now.
    pub ready: u64,
    /// When the oldest of them became visible (ms since the epoch).
    pub ready_since: Option<i64>,
    /// Batches being delivered (open leases).
    pub leases: u64,
    /// Messages in those batches.
    pub in_flight: u64,
    /// Messages waiting for their delay.
    pub delayed: u64,
    /// All messages.
    pub total: u64,
    /// Bytes of their bodies.
    pub bytes: u64,
    /// When the oldest was sent (ms since the epoch).
    pub oldest: Option<i64>,
}

fn now_ms() -> i64 {
    i64::try_from(crate::clock::now().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn ms(seconds: u64) -> i64 {
    i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX)
}

/// Database ids whose schema this process created (or found).
static SCHEMAS: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(Default::default);
/// Application, environment and queue.
type QueueKey = (Uuid, String, String);
/// Delivery tasks of this process per queue.
static ACTIVE: LazyLock<Mutex<HashMap<QueueKey, u32>>> = LazyLock::new(Default::default);

/// A queue of a manifest: its name, settings, and consumer (component and settings).
pub type ManifestQueue = (String, QueueSettings, Option<(String, QueueConsumer)>);

/// One request to a queue or KV database's query API (ADR-0064) with the control plane's editor
/// token: `statements` (`{"sql", "params"}`) as one transaction, `schema` first when this process
/// has not seen the database yet. Returns the results of `statements`.
///
/// # Errors
///
/// The database node is not configured or reachable, or refused a statement.
pub async fn query(
    state: &AppState,
    database: Uuid,
    schema: &[&str],
    statements: Vec<Value>,
) -> Result<Vec<Value>, String> {
    let lock = || SCHEMAS.lock().unwrap_or_else(PoisonError::into_inner);
    for attempt in 0..2 {
        let known = attempt == 0 && lock().contains(&database);
        let skip = if known { 0 } else { schema.len() };
        let batch: Vec<Value> = schema
            .iter()
            .take(skip)
            .map(|sql| json!({ "sql": sql, "params": [] }))
            .chain(statements.iter().cloned())
            .collect();
        match call(state, database, &json!({ "batch": batch })).await {
            Ok(mut results) => {
                lock().insert(database);
                return Ok(results.split_off(skip.min(results.len())));
            }
            Err(e) if known && e.contains("no such table") => {
                lock().remove(&database);
            }
            Err(e) => return Err(e),
        }
    }
    Err("the database has no schema".into())
}

async fn call(state: &AppState, database: Uuid, body: &Value) -> Result<Vec<Value>, String> {
    let address = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
        .map(|b| b.database.clone())
        .ok_or("the database node is not configured ([hosting.bindings])")?;
    let vault = state.vault.as_ref().ok_or("the vault is not configured")?;
    let token = crate::storage::editor_token(state.storage.as_ref(), vault, database).await?;
    let request = hyper::Request::post(format!("http://{address}/v1/databases/{database}/query"))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| e.to_string())?;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let response = tokio::time::timeout(QUERY_TIMEOUT, client.request(request))
        .await
        .map_err(|_| "the database did not answer in time".to_owned())?
        .map_err(|e| format!("the database node is not reachable: {e}"))?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| "the database's answer is too large".to_owned())?
        .to_bytes();
    let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if status.is_success() {
        return answer["results"]
            .as_array()
            .cloned()
            .ok_or_else(|| "the database answered no results".to_owned());
    }
    Err(format!(
        "the database refused ({status} {}): {}",
        answer["error"]["code"].as_str().unwrap_or_default(),
        answer["error"]["message"].as_str().unwrap_or_default()
    ))
}

fn rows(result: Option<&Value>) -> Vec<Vec<Value>> {
    result
        .and_then(|r| r["rows"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| row.as_array().cloned())
        .collect()
}

fn int(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn count(value: Option<&Value>) -> u64 {
    int(value).and_then(|n| u64::try_from(n).ok()).unwrap_or(0)
}

fn changes(result: Option<&Value>) -> u64 {
    result
        .and_then(|r| r["meta"]["changes"].as_u64())
        .unwrap_or(0)
}

/// The state of every queue from the result of [`STATE`].
fn states(result: Option<&Value>) -> BTreeMap<String, QueueState> {
    rows(result)
        .into_iter()
        .filter_map(|row| {
            let name = row.first()?.as_str()?.to_owned();
            Some((
                name,
                QueueState {
                    ready: count(row.get(1)),
                    ready_since: int(row.get(2)),
                    leases: count(row.get(3)),
                    in_flight: count(row.get(4)),
                    delayed: count(row.get(5)),
                    total: count(row.get(6)),
                    bytes: count(row.get(7)),
                    oldest: int(row.get(8)),
                },
            ))
        })
        .collect()
}

/// The queues of a manifest with their settings and consumers (component and settings).
#[must_use]
pub fn queues_of(manifest: &Manifest) -> Vec<ManifestQueue> {
    manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Queue)
        .map(|(name, spec)| {
            let consumer = manifest.components.iter().find_map(|c| {
                c.consumers
                    .iter()
                    .find(|q| &q.queue == name)
                    .map(|q| (c.name.clone(), q.clone()))
            });
            (name.clone(), spec.queue.unwrap_or_default(), consumer)
        })
        .collect()
}

/// Upkeep of an environment's queues in one request: settings from the manifest, retention,
/// dead messages to their dead-letter queues; returns the state of every queue.
///
/// # Errors
///
/// The database node failed.
pub async fn maintain(
    state: &AppState,
    database: Uuid,
    queues: &[ManifestQueue],
) -> Result<BTreeMap<String, QueueState>, String> {
    let now = now_ms();
    let mut statements = Vec::new();
    for (name, settings, consumer) in queues {
        let consumer = consumer.as_ref().map(|(_, c)| c);
        statements.push(json!({ "sql": SETTINGS, "params": [
            name,
            consumer.map_or(3, |c| c.retries),
            ms(consumer.map_or(0, |c| c.retry_delay_seconds)),
            ms(settings.delivery_delay_seconds),
            ms(settings.retention_seconds),
            consumer.and_then(|c| c.dead_letter.clone()),
        ] }));
        statements.push(json!({ "sql": RETENTION, "params": [name, now] }));
        statements.push(json!({ "sql": EXPIRE, "params": [name, now] }));
        statements.extend(bury(name, now));
    }
    statements.push(json!({ "sql": STATE, "params": [now] }));
    let results = query(state, database, &SCHEMA, statements).await?;
    Ok(states(results.last()))
}

/// The state of every queue of a queue database, without changing anything.
///
/// # Errors
///
/// The database node failed.
pub async fn snapshot(
    state: &AppState,
    database: Uuid,
) -> Result<BTreeMap<String, QueueState>, String> {
    let results = query(
        state,
        database,
        &SCHEMA,
        vec![json!({ "sql": STATE, "params": [now_ms()] })],
    )
    .await?;
    Ok(states(results.first()))
}

/// Whether a consumer's queue has a batch due: a full batch, or a message that waited long
/// enough.
fn due(state: &QueueState, consumer: &QueueConsumer, now: i64) -> bool {
    state.ready >= u64::from(consumer.batch_size)
        || (state.ready > 0
            && state.ready_since.is_some_and(|since| {
                now - since >= i64::try_from(consumer.max_wait_ms).unwrap_or(i64::MAX)
            }))
}

/// The environment's queue database, when it has one.
async fn queue_database(
    state: &AppState,
    application: Uuid,
    environment: &str,
) -> Result<Option<Uuid>, String> {
    Ok(state
        .databases
        .app_database(application, environment, crate::provision::QUEUES_LINK)
        .await
        .map_err(|e| e.to_string())?
        .map(|d| d.database_id))
}

/// An environment: application and name.
type EnvKey = (Uuid, String);

/// Queue sends the dispatcher looks at at once, per control plane (in [`crate::runner::RunnerHub`]).
#[derive(Debug, Default)]
pub struct Signals {
    /// Environments with new messages, and the runner that reported them (`None`: this process).
    pending: Mutex<BTreeSet<(Uuid, String, Option<Uuid>)>>,
    notify: tokio::sync::Notify,
    /// Whether the listener of this control plane runs.
    started: AtomicBool,
    /// Environments being looked at; `true`: once more afterwards.
    running: Mutex<HashMap<EnvKey, bool>>,
    /// The earliest wake-up scheduled per environment (ms since the epoch).
    timers: Mutex<HashMap<EnvKey, i64>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Signals {
    /// Messages were sent to queues of an environment (by a runner's proxy: `node`).
    pub fn sent(&self, application: Uuid, environment: &str, node: Option<Uuid>) {
        locked(&self.pending).insert((application, environment.to_owned(), node));
        self.notify.notify_one();
    }

    /// The environments signalled since the last call; waits for one.
    async fn next(&self) -> BTreeSet<(Uuid, String, Option<Uuid>)> {
        loop {
            let taken = std::mem::take(&mut *locked(&self.pending));
            if !taken.is_empty() {
                return taken;
            }
            self.notify.notified().await;
        }
    }

    /// Whether `key` may be looked at now; otherwise it is looked at again after the running look.
    fn begin(&self, key: &EnvKey) -> bool {
        let mut running = locked(&self.running);
        if let Some(again) = running.get_mut(key) {
            *again = true;
            return false;
        }
        running.insert(key.clone(), false);
        true
    }

    /// Ends a look at `key`; returns whether to look again.
    fn end(&self, key: &EnvKey) -> bool {
        let mut running = locked(&self.running);
        if running.get(key).copied().unwrap_or(false) {
            running.insert(key.clone(), false);
            return true;
        }
        running.remove(key);
        false
    }

    /// Whether a wake-up at `at` is needed (none earlier is scheduled); records it.
    fn schedule(&self, key: &EnvKey, at: i64) -> bool {
        let mut timers = locked(&self.timers);
        if timers.get(key).is_some_and(|t| *t <= at) {
            return false;
        }
        timers.insert(key.clone(), at);
        true
    }

    /// The wake-up at `at` happened.
    fn fired(&self, key: &EnvKey, at: i64) {
        let mut timers = locked(&self.timers);
        if timers.get(key) == Some(&at) {
            timers.remove(key);
        }
    }
}

/// Starts the listener of this control plane once; it ends with the control plane.
fn listen(state: &Arc<AppState>) {
    if state.runner_hub.queues.started.swap(true, Ordering::SeqCst) {
        return;
    }
    let hub = Arc::clone(&state.runner_hub);
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            let signalled = hub.queues.next().await;
            let Some(state) = state.upgrade() else {
                return;
            };
            for (application, environment, node) in signalled {
                let key = (application, environment);
                if !hub.queues.begin(&key) {
                    continue;
                }
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    loop {
                        if let Err(error) = signalled_pass(&state, &key, node).await {
                            tracing::debug!(application = %key.0, environment = key.1, error, "queue signal failed");
                        }
                        if !state.runner_hub.queues.end(&key) {
                            break;
                        }
                    }
                });
            }
        }
    });
}

/// Looks at the queues of an environment that got messages, when its live deployment runs on
/// `node` (a runner's signal) or anywhere (this process's).
async fn signalled_pass(
    state: &Arc<AppState>,
    (application, environment): &EnvKey,
    node: Option<Uuid>,
) -> Result<(), String> {
    let Some(d) = state
        .hosting
        .live_app_deployment(*application, environment)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    if node.is_some_and(|node| node != d.node_id) {
        return Err("a runner signalled an environment it does not host".into());
    }
    pass(state, &d).await
}

/// Wakes the listener for `key` at `at` (ms since the epoch), when a waiting batch is due then.
fn wake_at(state: &Arc<AppState>, key: EnvKey, at: i64) {
    if !state.runner_hub.queues.schedule(&key, at) {
        return;
    }
    let hub = Arc::clone(&state.runner_hub);
    let delay = u64::try_from(at.saturating_sub(now_ms())).unwrap_or(0);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        hub.queues.fired(&key, at);
        hub.queues.sent(key.0, &key.1, None);
    });
}

/// One pass: upkeep of every environment with queues, delivery tasks for due batches.
///
/// # Errors
///
/// Returns the first store error.
pub async fn tick(state: &Arc<AppState>) -> Result<(), String> {
    if state
        .hosting_config
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
        .is_none()
    {
        return Ok(());
    }
    listen(state);
    let live = state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    for d in live {
        pass(state, &d).await?;
    }
    Ok(())
}

/// Upkeep of one live deployment's queues and delivery tasks for its due batches; a batch that
/// waits for `max_wait` wakes the listener when it is due.
///
/// # Errors
///
/// A store error.
async fn pass(state: &Arc<AppState>, d: &AppDeployment) -> Result<(), String> {
    {
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            return Ok(());
        };
        let queues = queues_of(&manifest);
        if queues.is_empty() {
            return Ok(());
        }
        let Some(database) = queue_database(state, d.application_id, &d.environment).await? else {
            return Ok(());
        };
        let states = match maintain(state, database, &queues).await {
            Ok(states) => states,
            Err(error) => {
                tracing::debug!(application = %d.application_id, environment = d.environment, error, "queue upkeep failed");
                return Ok(());
            }
        };
        let now = now_ms();
        for (name, _, consumer) in queues {
            let Some((component, consumer)) = consumer else {
                continue;
            };
            let Some(queue_state) = states.get(&name) else {
                continue;
            };
            if queue_state.leases >= u64::from(consumer.concurrency) {
                continue;
            }
            if !due(queue_state, &consumer, now) {
                if let Some(since) = queue_state.ready_since.filter(|_| queue_state.ready > 0) {
                    let wait = i64::try_from(consumer.max_wait_ms).unwrap_or(i64::MAX);
                    wake_at(
                        state,
                        (d.application_id, d.environment.clone()),
                        since.saturating_add(wait),
                    );
                }
                continue;
            }
            let key = (d.application_id, d.environment.clone(), name.clone());
            {
                let mut active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner);
                let running = active.entry(key.clone()).or_default();
                if *running >= consumer.concurrency {
                    continue;
                }
                *running += 1;
            }
            let state = Arc::clone(state);
            let d = d.clone();
            tokio::spawn(async move {
                deliver(&state, &d, database, (&name, &component, &consumer)).await;
                let mut active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(running) = active.get_mut(&key) {
                    *running = running.saturating_sub(1);
                    if *running == 0 {
                        active.remove(&key);
                    }
                }
            });
        }
    }
    Ok(())
}

/// A leased message as the consumer gets it.
fn message(row: &[Value]) -> Option<Value> {
    let id = row.first()?.as_str()?;
    let content_type = row.get(2).and_then(Value::as_str).unwrap_or("json");
    let bytes = match row.get(1)? {
        Value::Object(map) => base64::engine::general_purpose::STANDARD
            .decode(map.get("blob")?.as_str()?)
            .ok()?,
        Value::String(text) => text.clone().into_bytes(),
        _ => return None,
    };
    let body = match content_type {
        "json" => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        "text" => Value::String(String::from_utf8_lossy(&bytes).into_owned()),
        _ => Value::String(base64::engine::general_purpose::STANDARD.encode(&bytes)),
    };
    Some(json!({
        "id": id,
        "timestamp": int(row.get(4)),
        "attempts": int(row.get(3)),
        "content_type": content_type,
        "body": body,
    }))
}

/// What the consumer decided: acknowledged ids and retried ones with their delay (ms). Ids in
/// neither list are acknowledged after a 2xx answer; anything else retries the whole batch.
fn decisions(answer: &crate::invoke::Answer, ids: &[String]) -> (Vec<String>, Vec<Value>) {
    let parsed: Option<Value> = answer
        .ok()
        .then(|| serde_json::from_slice(&answer.body).ok())
        .flatten();
    let Some(parsed) = parsed else {
        return (
            Vec::new(),
            ids.iter().map(|id| json!({ "id": id })).collect(),
        );
    };
    let mut delays: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for r in parsed["retry"].as_array().into_iter().flatten() {
        if let Some(id) = r["id"].as_str().filter(|id| ids.iter().any(|i| i == id)) {
            let delay = r["delay_seconds"]
                .as_u64()
                .map(|s| ms(s.min(opngw_core::manifest::QUEUE_MAX_DELAY)));
            delays.insert(id.to_owned(), delay);
        }
    }
    let acked = ids
        .iter()
        .filter(|id| !delays.contains_key(*id))
        .cloned()
        .collect();
    let retries = delays
        .into_iter()
        .map(|(id, delay)| json!({ "id": id, "delay_ms": delay }))
        .collect();
    (acked, retries)
}

/// Delivers due batches of one queue to its consumer for up to [`BURST`].
async fn deliver(
    state: &Arc<AppState>,
    d: &AppDeployment,
    database: Uuid,
    (queue, component, consumer): (&str, &str, &QueueConsumer),
) {
    let started = std::time::Instant::now();
    while started.elapsed() < BURST {
        match deliver_one(state, d, database, (queue, component, consumer)).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(application = %d.application_id, environment = d.environment, queue, error, "queue delivery failed");
                return;
            }
        }
    }
}

/// Leases, delivers and settles one batch; returns whether another batch is due.
async fn deliver_one(
    state: &Arc<AppState>,
    d: &AppDeployment,
    database: Uuid,
    (queue, component, consumer): (&str, &str, &QueueConsumer),
) -> Result<bool, String> {
    let now = now_ms();
    let lease = Uuid::new_v4().simple().to_string();
    let limit = DELIVERY_TIMEOUT
        + Duration::try_from(crate::invoke::READY_LIMIT).unwrap_or(Duration::from_mins(2))
        + Duration::from_secs(30);
    let until = now.saturating_add(i64::try_from(limit.as_millis()).unwrap_or(i64::MAX));
    let results = query(
        state,
        database,
        &SCHEMA,
        vec![
            json!({ "sql": LEASE, "params": [queue, now, lease, until, consumer.batch_size, BATCH_BYTES, consumer.concurrency] }),
            json!({ "sql": LEASED, "params": [lease] }),
        ],
    )
    .await?;
    let messages: Vec<Value> = rows(results.get(1))
        .iter()
        .filter_map(|row| message(row))
        .collect();
    if messages.is_empty() {
        return Ok(false);
    }
    let ids: Vec<String> = messages
        .iter()
        .filter_map(|m| m["id"].as_str().map(str::to_owned))
        .collect();
    let started_at = crate::clock::now();
    let body = json!({ "version": 1, "queue": queue, "messages": messages });
    let answer = crate::invoke::call(
        state,
        d,
        component,
        (QUEUE_PATH, body.to_string().into_bytes()),
        DELIVERY_TIMEOUT,
    )
    .await;
    let (acked, retried) = decisions(&answer, &ids);
    let now = now_ms();
    let mut settle = vec![
        json!({ "sql": ACK, "params": [queue, lease, Value::from(acked.clone()).to_string()] }),
        json!({ "sql": RETRY, "params": [queue, lease, now, Value::from(retried.clone()).to_string()] }),
    ];
    settle.extend(bury(queue, now));
    settle.push(json!({ "sql": READY, "params": [queue, now] }));
    let results = query(state, database, &SCHEMA, settle).await?;
    let mut error = answer.problem();
    if error.is_none() && answer.ok() {
        // A handler that threw still answers 200; its error is in the body.
        error = serde_json::from_slice::<Value>(&answer.body)
            .ok()
            .and_then(|v| v["error"].as_str().map(|e| crate::invoke::cut(e, 4096)));
    }
    let delivery = QueueDelivery {
        id: 0,
        queue: queue.to_owned(),
        component: component.to_owned(),
        started_at,
        duration_ms: answer.duration_ms,
        messages: ids.len() as u64,
        acked: changes(results.first()),
        retried: changes(results.get(1)),
        dead_lettered: changes(results.get(2)) + changes(results.get(3)),
        http_status: answer.status,
        error,
    };
    if let Err(e) = state
        .runners
        .record_queue_delivery((d.application_id, &d.environment), &delivery)
        .await
    {
        tracing::error!(error = %e, "cannot record a queue delivery");
    }
    let ready = rows(results.get(4));
    let backlog = QueueState {
        ready: count(ready.first().and_then(|r| r.first())),
        ready_since: int(ready.first().and_then(|r| r.get(1))),
        ..QueueState::default()
    };
    Ok(answer.ok() && due(&backlog, consumer, now))
}

/// Sends messages to a queue from the control plane (the console's "send"): `messages` as the
/// bindings RPC takes them (`{"body", "content_type", "delay_seconds"}`, already checked).
///
/// # Errors
///
/// The database node failed.
pub async fn send(
    state: &AppState,
    database: Uuid,
    queue: &str,
    rows: &[Value],
) -> Result<(), String> {
    query(
        state,
        database,
        &SCHEMA,
        vec![json!({
            "sql": "INSERT INTO messages (queue, id, body, content_type, enqueued_at, visible_at) SELECT ?1, value ->> '$.id', unhex(value ->> '$.body'), value ->> '$.content_type', ?2, ?2 + coalesce(value ->> '$.delay_ms', (SELECT delivery_delay_ms FROM queues WHERE name = ?1), 0) FROM json_each(?3)",
            "params": [queue, now_ms(), Value::from(rows.to_vec()).to_string()],
        })],
    )
    .await
    .map(|_| ())
}

/// Messages of a queue in the order they were sent, without leasing them: those after the
/// message with sequence number `after`, at most `limit`, with the sequence number of the last
/// one when more follow.
///
/// # Errors
///
/// The database node failed.
pub async fn peek(
    state: &AppState,
    database: Uuid,
    queue: &str,
    (after, limit): (i64, u32),
) -> Result<(Vec<Value>, Option<i64>), String> {
    let now = now_ms();
    let results = query(
        state,
        database,
        &SCHEMA,
        vec![json!({
            "sql": "SELECT id, body, content_type, attempts, enqueued_at, visible_at, lease_until, seq FROM messages WHERE queue = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            "params": [queue, after, limit + 1],
        })],
    )
    .await?;
    let found = rows(results.first());
    let more = found.len() > limit as usize;
    let page: Vec<&Vec<Value>> = found.iter().take(limit as usize).collect();
    let next = if more {
        page.last().and_then(|row| int(row.get(7)))
    } else {
        None
    };
    let messages = page
        .into_iter()
        .filter_map(|row| {
            let mut m = message(row)?;
            m["visible_at"] = json!(int(row.get(5)));
            m["in_flight"] = json!(int(row.get(6)).is_some_and(|until| until > now));
            Some(m)
        })
        .collect();
    Ok((messages, next))
}

/// Moves messages of dead-letter queue `dead_letter` back to `queue`, visible at once with their
/// attempts reset: the ids `ids`, or every one; messages in flight stay. Returns how many moved.
///
/// # Errors
///
/// The database node failed.
pub async fn redrive(
    state: &AppState,
    database: Uuid,
    (queue, dead_letter): (&str, &str),
    ids: Option<&[String]>,
) -> Result<u64, String> {
    let results = query(
        state,
        database,
        &SCHEMA,
        vec![json!({
            "sql": REDRIVE,
            "params": [queue, dead_letter, now_ms(), ids.map(|ids| Value::from(ids.to_vec()).to_string())],
        })],
    )
    .await?;
    Ok(changes(results.first()))
}

/// Deletes every message of a queue; returns how many.
///
/// # Errors
///
/// The database node failed.
pub async fn purge(state: &AppState, database: Uuid, queue: &str) -> Result<u64, String> {
    let results = query(
        state,
        database,
        &SCHEMA,
        vec![json!({ "sql": "DELETE FROM messages WHERE queue = ?1", "params": [queue] })],
    )
    .await?;
    Ok(changes(results.first()))
}

/// The queue database of an environment (for the API).
///
/// # Errors
///
/// A store failure.
pub async fn database_of(
    state: &AppState,
    application: Uuid,
    environment: &str,
) -> Result<Option<Uuid>, String> {
    queue_database(state, application, environment).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> crate::invoke::Answer {
        crate::invoke::Answer {
            status: Some(status),
            body: body.as_bytes().to_vec(),
            error: None,
            duration_ms: 1,
        }
    }

    #[test]
    fn consumers_decide_and_failures_retry_everything() {
        let ids = vec!["a".to_owned(), "b".to_owned(), "c".to_owned()];
        let (acked, retried) = decisions(
            &answer(
                200,
                r#"{"ack":["a"],"retry":[{"id":"b","delay_seconds":30},{"id":"x"}]}"#,
            ),
            &ids,
        );
        assert_eq!(acked, ["a", "c"]);
        assert_eq!(retried, [json!({ "id": "b", "delay_ms": 30_000 })]);
        let (acked, retried) = decisions(&answer(500, "boom"), &ids);
        assert_eq!(acked, Vec::<String>::new());
        assert_eq!(retried.len(), 3);
        let (acked, _) = decisions(&answer(200, "{}"), &ids);
        assert_eq!(acked, ids);
    }

    #[test]
    fn batches_are_due_when_full_or_waited_for() {
        let consumer = QueueConsumer::new("jobs");
        let state = |ready, since| QueueState {
            ready,
            ready_since: since,
            ..QueueState::default()
        };
        assert!(due(&state(10, Some(1_000)), &consumer, 1_000));
        assert!(!due(&state(3, Some(1_000)), &consumer, 5_999));
        assert!(due(&state(3, Some(1_000)), &consumer, 6_000));
        assert!(!due(&state(0, None), &consumer, 60_000));
    }

    #[test]
    fn leased_rows_become_messages() {
        let row = vec![
            json!("m1"),
            json!({ "blob": "eyJuIjoxfQ==" }),
            json!("json"),
            json!(2),
            json!(1_700_000_000_000_i64),
        ];
        assert_eq!(
            message(&row),
            Some(
                json!({ "id": "m1", "timestamp": 1_700_000_000_000_i64, "attempts": 2, "content_type": "json", "body": { "n": 1 } })
            )
        );
        let bytes = vec![
            json!("m2"),
            json!({ "blob": "AAE=" }),
            json!("bytes"),
            json!(1),
            json!(1),
        ];
        assert_eq!(message(&bytes).unwrap()["body"], "AAE=");
    }
}
