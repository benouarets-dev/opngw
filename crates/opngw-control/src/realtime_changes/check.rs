//! The checks of realtime changes per subscriber (ADR-0170 §2): an event goes to a subscriber
//! only as the row the subscriber may read now.
//!
//! PostgreSQL asks the instance itself: per table of a batch and per distinct claims set among
//! the table's subscribers one `Query` step, run by the runner as `<database>_realtime` with
//! `SET LOCAL ROLE` to the application role and the claims as `request.jwt.claims`, selects the
//! columns the application role may select of the batch's rows by primary key (bound as a
//! parameter, never written into the statement). The row the step returns *is* what is sent;
//! a row it does not return is not sent; the logged payload never is. SQLite has no RLS: the
//! manifest's rule (`all`, `owner`, `scope`) is evaluated here on the row as read.
//!
//! Whatever is not checked is not delivered: a failing or late step closes its subscribers with
//! `checks_behind`, a step not reached in the pass's budget waits for the next pass, and a
//! result is sent only while the subscriber's claims are still those it was checked with
//! (otherwise it is checked again, once, with the new ones).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use opngw_core::manifest::{ChangeStream, RealtimeDeletes, RealtimeRule};
use opngw_proto::runner::{Query, QueryAnswer, QueryStep, QueryValue};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::subscribers::{CloseReason, Delivery, Hub, Outgoing, Snapshot, StreamKey};
use super::{CALL_BYTES, CALL_WAIT, CHECK_CHUNK, CHECK_STEPS, STEP_TIMEOUT_MS};
use crate::changes::{ChangeType, MAX_EVENT};

/// Runs `Query` calls on a runner: the runner hub in production, a double in tests.
#[async_trait]
pub trait QueryRunner: Send + Sync {
    /// Runs `query` on runner `node`, waiting up to `wait` for the answer.
    ///
    /// # Errors
    ///
    /// The runner is not connected or did not answer in time.
    async fn query(&self, node: Uuid, query: Query, wait: Duration) -> Result<QueryAnswer, String>;

    /// Whether runner `node` runs `Query` steps (the capability `query-claims`, ADR-0170 §6).
    async fn checks_claims(&self, node: Uuid) -> bool;
}

/// The runner hub of a control plane as a [`QueryRunner`].
pub struct HubRunner<'a>(pub &'a crate::api::AppState);

impl std::fmt::Debug for HubRunner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HubRunner")
    }
}

#[async_trait]
impl QueryRunner for HubRunner<'_> {
    async fn query(&self, node: Uuid, query: Query, wait: Duration) -> Result<QueryAnswer, String> {
        self.0.runner_hub.query(node, query, wait).await
    }

    async fn checks_claims(&self, node: Uuid) -> bool {
        crate::changes::runner_checks_claims(self.0, node)
            .await
            .unwrap_or(false)
    }
}

/// Where a PostgreSQL stream's checks run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTarget {
    pub node: Uuid,
    pub workload: String,
    pub database: String,
    /// `<database>_realtime`: logs in, may only `SET LOCAL ROLE`.
    pub user: String,
    /// The application role every step switches to.
    pub role: String,
}

impl PgTarget {
    /// The checks of a stream's instance.
    #[must_use]
    pub fn of(target: &crate::changes::postgres::Target) -> Self {
        Self {
            node: target.node,
            workload: target.instance.workload_id.clone(),
            database: target.instance.database.clone(),
            user: opngw_core::manifest::postgres_realtime_role(&target.instance.role_base),
            role: target.instance.roles().1,
        }
    }
}

/// How a stream's events are checked.
#[derive(Clone, Copy)]
pub enum Checker<'a> {
    Postgres {
        runner: &'a dyn QueryRunner,
        target: &'a PgTarget,
    },
    Sqlite,
}

impl std::fmt::Debug for Checker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Postgres { target, .. } => f.debug_tuple("Postgres").field(target).finish(),
            Self::Sqlite => f.write_str("Sqlite"),
        }
    }
}

/// The check budget (ADR-0170 §3); the defaults are the constants of [`super`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Steps per pass.
    pub steps: usize,
    /// `statement_timeout` of a step.
    pub step_timeout_ms: u32,
    /// How long one runner call may take.
    pub call_wait: Duration,
    /// Statement, claims and parameter bytes per runner call.
    pub call_bytes: usize,
    /// Events checked together.
    pub chunk: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            steps: CHECK_STEPS,
            step_timeout_ms: STEP_TIMEOUT_MS,
            call_wait: CALL_WAIT,
            call_bytes: CALL_BYTES,
            chunk: CHECK_CHUNK,
        }
    }
}

/// What a fan-out did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FanOut {
    /// The cursor of the last event handled (delivered or not); none: none was.
    pub through: Option<String>,
    /// Every event was handled; false: the budget ran out and the rest waits.
    pub complete: bool,
    /// Frames sent.
    pub sent: usize,
    /// Why nothing could be checked (a runner without `query-claims`).
    pub error: Option<String>,
}

/// One event as the checks see it.
#[derive(Debug, Clone)]
struct Event {
    cursor: String,
    kind: ChangeType,
    schema: String,
    table: String,
    /// As the stream names it: `schema.table` (PostgreSQL), the table (SQLite).
    name: String,
    at: Value,
    key: Option<Map<String, Value>>,
    record: Option<Map<String, Value>>,
    old: Option<Map<String, Value>>,
}

fn object(value: &Value) -> Option<Map<String, Value>> {
    value.as_object().cloned()
}

impl Event {
    fn parse(value: &Value, postgres: bool) -> Option<Self> {
        let kind = match value["type"].as_str()? {
            "INSERT" => ChangeType::Insert,
            "UPDATE" => ChangeType::Update,
            "DELETE" => ChangeType::Delete,
            "TRUNCATE" => ChangeType::Truncate,
            _ => return None,
        };
        let schema = value["schema"].as_str()?.to_owned();
        let table = value["table"].as_str()?.to_owned();
        Some(Self {
            cursor: value["cursor"].as_str()?.to_owned(),
            kind,
            name: if postgres {
                format!("{schema}.{table}")
            } else {
                table.clone()
            },
            schema,
            table,
            at: value["commit_timestamp"].clone(),
            key: object(&value["primary_key"]).filter(|k| !k.is_empty()),
            record: object(&value["record"]),
            old: object(&value["old_record"]),
        })
    }
}

/// Several events of one row in a chunk become the last one (§2), in the order of the kept
/// events' cursors; events without a key stay as they are.
fn coalesce(events: Vec<Event>) -> Vec<Event> {
    let mut last: HashMap<(String, String), usize> = HashMap::new();
    for (i, e) in events.iter().enumerate() {
        if let Some(key) = &e.key
            && e.kind != ChangeType::Truncate
        {
            last.insert((e.name.clone(), Value::Object(key.clone()).to_string()), i);
        }
    }
    events
        .into_iter()
        .enumerate()
        .filter(|(i, e)| {
            e.kind == ChangeType::Truncate
                || e.key.as_ref().is_none_or(|key| {
                    last.get(&(e.name.clone(), Value::Object(key.clone()).to_string())) == Some(i)
                })
        })
        .map(|(_, e)| e)
        .collect()
}

/// What the instance says of a table, once per pass (§2: the only thing kept across events).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    rls: bool,
    /// Columns the application role may select, with their types, in table order.
    columns: Vec<(String, String)>,
    key: Vec<String>,
}

/// The facts of tables (`$1`: their `schema.table` names as JSON) for the application role
/// (`$2`): row-level security, the selectable columns with types, the primary key.
const FACTS: &str = "SELECT n.nspname || '.' || c.relname, c.relrowsecurity::text, \
     coalesce((SELECT json_agg(json_build_array(a.attname, format_type(a.atttypid, a.atttypmod)) \
       ORDER BY a.attnum) FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 \
       AND NOT a.attisdropped AND has_column_privilege($2::name, c.oid, a.attnum, 'SELECT')), \
       '[]')::text, \
     coalesce((SELECT json_agg(a.attname ORDER BY k.o) FROM pg_index i \
       CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, o) \
       JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum \
       WHERE i.indrelid = c.oid AND i.indisprimary), '[]')::text \
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p') \
     AND n.nspname || '.' || c.relname IN (SELECT json_array_elements_text($1::json))";

fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The statement of a check step: the selectable columns as text of the rows whose primary key
/// is in `$1` (a JSON array of key objects, typed by the table's own row type), with the
/// position of each in `$1`. Row-level security applies: the step runs as the application role
/// with the subscriber's claims.
fn check_sql(schema: &str, table: &str, facts: &Facts) -> String {
    let from = format!("{}.{}", identifier(schema), identifier(table));
    let columns: Vec<String> = facts
        .columns
        .iter()
        .map(|(c, _)| format!("t.{}::text", identifier(c)))
        .collect();
    let on: Vec<String> = facts
        .key
        .iter()
        .map(|k| format!("t.{0} = k.{0}", identifier(k)))
        .collect();
    format!(
        "SELECT k.ordinality::text, {} FROM {from} AS t JOIN \
         json_populate_recordset(NULL::{from}, $1::json) WITH ORDINALITY AS k ON {}",
        columns.join(", "),
        on.join(" AND ")
    )
}

/// The result of one step.
#[derive(Debug, Clone)]
enum Checked {
    /// The rows it returned, by their position among the step's keys.
    Rows(HashMap<usize, Map<String, Value>>),
    /// The application role may not read the table at all (`42501`): nothing is visible.
    Denied,
    /// It failed or was not run: its subscribers are behind.
    Failed,
}

/// One check step: a table and a claims set, the events (by index) whose rows it reads.
#[derive(Debug, Clone)]
struct Step {
    name: String,
    claims: String,
    events: Vec<usize>,
}

fn text(value: &QueryValue) -> Option<&str> {
    (!value.null).then_some(value.text.as_str())
}

/// Runs steps in as few runner calls as the call size allows; a failing step ends its call
/// (the transaction is aborted), the rest go in the next.
#[allow(clippy::too_many_lines)] // the steps, the calls, the answers: one loop
async fn run_steps(
    (runner, target): (&dyn QueryRunner, &PgTarget),
    limits: &Limits,
    (events, facts): (&[Event], &HashMap<String, Facts>),
    steps: &[Step],
) -> Vec<Checked> {
    let mut results = vec![Checked::Failed; steps.len()];
    let built: Vec<Option<QueryStep>> = steps
        .iter()
        .map(|step| {
            let f = facts.get(&step.name)?;
            if f.key.is_empty() || f.columns.is_empty() {
                return None;
            }
            let first = &events[*step.events.first()?];
            let keys: Vec<Value> = step
                .events
                .iter()
                .map(|i| Value::Object(events[*i].key.clone().unwrap_or_default()))
                .collect();
            Some(QueryStep {
                role: target.role.clone(),
                claims: step.claims.clone(),
                sql: check_sql(&first.schema, &first.table, f),
                params: vec![QueryValue {
                    null: false,
                    text: Value::Array(keys).to_string(),
                }],
            })
        })
        .collect();
    // A table without a key or without a selectable column cannot be checked: nothing of it is
    // visible.
    for (i, b) in built.iter().enumerate() {
        if b.is_none() {
            results[i] = Checked::Denied;
        }
    }
    let mut next = 0;
    while next < steps.len() {
        if built[next].is_none() {
            next += 1;
            continue;
        }
        let mut batch = Vec::new();
        let mut bytes = 0;
        let mut index = Vec::new();
        let mut at = next;
        while at < steps.len() {
            if let Some(step) = &built[at] {
                let size = step.sql.len()
                    + step.claims.len()
                    + step.params.iter().map(|p| p.text.len()).sum::<usize>();
                if !batch.is_empty() && bytes + size > limits.call_bytes {
                    break;
                }
                bytes += size;
                batch.push(step.clone());
                index.push(at);
            }
            at += 1;
        }
        let rows = |i: usize| u32::try_from(steps[i].events.len()).unwrap_or(u32::MAX);
        let query = Query {
            workload: target.workload.clone(),
            user: target.user.clone(),
            database: target.database.clone(),
            write: false,
            max_rows: index.iter().map(|i| rows(*i)).max().unwrap_or(1),
            timeout_ms: limits.step_timeout_ms,
            steps: batch,
            ..Query::default()
        };
        let answer = runner.query(target.node, query, limits.call_wait).await;
        let answer = match answer {
            Ok(a) if a.error.is_empty() => a,
            Ok(a) => {
                tracing::debug!(error = a.error, "a realtime check failed on the runner");
                next = at;
                continue;
            }
            Err(error) => {
                tracing::debug!(error, "a realtime check did not reach the runner in time");
                next = at;
                continue;
            }
        };
        next = at;
        for (n, i) in index.iter().enumerate() {
            let Some(step) = answer.steps.get(n) else {
                // Not run: the transaction ended before it. The rest goes again.
                next = *i;
                break;
            };
            if !step.sqlstate.is_empty() {
                tracing::debug!(
                    sqlstate = step.sqlstate,
                    message = step.message,
                    "a realtime check step failed"
                );
                results[*i] = if step.sqlstate == "42501" {
                    Checked::Denied
                } else {
                    Checked::Failed
                };
                next = index.get(n + 1).copied().unwrap_or(at);
                break;
            }
            let f = &facts[&steps[*i].name];
            let mut found = HashMap::new();
            for row in &step.rows {
                let Some(position) = row
                    .values
                    .first()
                    .and_then(text)
                    .and_then(|p| p.parse::<usize>().ok())
                    .and_then(|p| p.checked_sub(1))
                else {
                    continue;
                };
                let record: Map<String, Value> = f
                    .columns
                    .iter()
                    .zip(row.values.iter().skip(1))
                    .map(|((name, kind), v)| {
                        (
                            name.clone(),
                            crate::changes::postgres::typed(kind, text(v), false),
                        )
                    })
                    .collect();
                if let Some(event) = steps[*i].events.get(position) {
                    found.insert(*event, record);
                }
            }
            results[*i] = Checked::Rows(found);
        }
    }
    results
}

/// Reads the facts of tables not yet known in this pass.
async fn load_facts(
    (runner, target): (&dyn QueryRunner, &PgTarget),
    limits: &Limits,
    names: &BTreeSet<String>,
    facts: &mut HashMap<String, Facts>,
) -> Result<(), String> {
    let missing: Vec<&String> = names.iter().filter(|n| !facts.contains_key(*n)).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let query = Query {
        workload: target.workload.clone(),
        user: target.user.clone(),
        database: target.database.clone(),
        write: false,
        max_rows: u32::try_from(missing.len()).unwrap_or(u32::MAX),
        timeout_ms: 1000,
        steps: vec![QueryStep {
            sql: FACTS.to_owned(),
            params: vec![
                QueryValue {
                    null: false,
                    text: json!(missing).to_string(),
                },
                QueryValue {
                    null: false,
                    text: target.role.clone(),
                },
            ],
            ..QueryStep::default()
        }],
        ..Query::default()
    };
    let answer = runner.query(target.node, query, limits.call_wait).await?;
    if !answer.error.is_empty() {
        return Err(answer.error);
    }
    let step = answer.steps.first().ok_or("the runner ran no step")?;
    if !step.sqlstate.is_empty() {
        return Err(format!("{} (SQLSTATE {})", step.message, step.sqlstate));
    }
    for row in &step.rows {
        let value = |i: usize| row.values.get(i).and_then(text);
        let (Some(name), Some(rls), Some(columns), Some(key)) =
            (value(0), value(1), value(2), value(3))
        else {
            continue;
        };
        let columns: Vec<(String, String)> = serde_json::from_str(columns).unwrap_or_default();
        let key: Vec<String> = serde_json::from_str(key).unwrap_or_default();
        facts.insert(
            name.to_owned(),
            Facts {
                rls: rls == "true",
                columns,
                key,
            },
        );
    }
    Ok(())
}

/// The columns of a table (`schema.table`) the application role may select, as the checks see
/// them; none when the instance has no such table. A join validates its filters with them.
///
/// # Errors
///
/// The runner or the instance failed.
pub async fn selectable_columns(
    runner: &dyn QueryRunner,
    target: &PgTarget,
    table: &str,
) -> Result<Option<Vec<String>>, String> {
    let mut facts = HashMap::new();
    let names = BTreeSet::from([table.to_owned()]);
    load_facts((runner, target), &Limits::default(), &names, &mut facts).await?;
    Ok(facts
        .remove(table)
        .map(|f| f.columns.into_iter().map(|(c, _)| c).collect()))
}

/// Who decides what of a realtime table a subscriber reads.
#[derive(Debug, Clone, Copy)]
enum Decider<'a> {
    /// PostgreSQL: the table's policies and grants, asked of the instance.
    Instance,
    /// SQLite: the manifest's rule.
    Rule(&'a RealtimeRule),
}

/// Whether the stream sends events of this table at all, and who decides.
fn realtime_table<'a>(spec: &'a ChangeStream, name: &str, postgres: bool) -> Option<Decider<'a>> {
    let tables = spec.realtime_tables()?;
    if !tables.is_empty() && !tables.iter().any(|t| t == name) {
        return None;
    }
    if postgres {
        return Some(Decider::Instance);
    }
    // SQLite: no rule, no realtime (§2).
    spec.realtime.as_ref()?.rules.get(name).map(Decider::Rule)
}

/// Whether a SQLite rule lets a subscriber read a row.
fn rule_allows(rule: &RealtimeRule, claims: &super::Claims, record: &Map<String, Value>) -> bool {
    match rule {
        RealtimeRule::All => true,
        RealtimeRule::Owner(column) => match (record.get(column), claims.sub()) {
            (Some(Value::String(owner)), Some(sub)) => owner == sub,
            (Some(Value::Number(owner)), Some(sub)) => owner.to_string() == sub,
            _ => false,
        },
        RealtimeRule::Scope(scope) => claims.scopes().iter().any(|s| s == scope),
    }
}

fn pick(row: &Map<String, Value>, columns: impl IntoIterator<Item = String>) -> Map<String, Value> {
    columns
        .into_iter()
        .filter_map(|c| Some((c.clone(), row.get(&c)?.clone())))
        .collect()
}

/// The `data` of a `postgres_changes` frame (§1) with the size marker of §3.
fn data(
    e: &Event,
    record: Option<&Map<String, Value>>,
    old_record: Option<&Map<String, Value>>,
    columns: &Value,
) -> Value {
    let mut out = json!({
        "schema": e.schema,
        "table": e.table,
        "commit_timestamp": e.at,
        "type": e.kind.as_str(),
        "record": record,
        "old_record": old_record,
        "columns": columns,
        "errors": null,
        "cursor": e.cursor,
    });
    if out.to_string().len() > MAX_EVENT {
        out["record"] = e.key.clone().map_or(Value::Null, Value::Object);
        out["old_record"] = Value::Null;
        out["too_large"] = Value::Bool(true);
    }
    out
}

/// One pass's context of a stream's fan-out.
struct Pass<'a> {
    hub: &'a Hub,
    spec: &'a ChangeStream,
    checker: Checker<'a>,
    limits: Limits,
    facts: HashMap<String, Facts>,
    steps: usize,
    sent: usize,
    /// Subscribers to close as behind at the end of the chunk.
    behind: HashSet<u64>,
}

impl Pass<'_> {
    const fn postgres(&self) -> bool {
        matches!(self.checker, Checker::Postgres { .. })
    }

    /// Whether a subscriber may get anything of this stream: without a token only with
    /// `anon: true` (§1).
    fn admits(&self, s: &Snapshot) -> bool {
        !s.claims.is_anon() || self.spec.realtime.as_ref().is_some_and(|r| r.anon)
    }

    fn deletes(&self, e: &Event) -> RealtimeDeletes {
        let engine = if self.postgres() {
            crate::changes::Engine::Postgres
        } else {
            crate::changes::Engine::Sqlite
        };
        let security: Vec<(String, bool)> = self
            .facts
            .get(&e.name)
            .map_or_else(Vec::new, |f| vec![(e.name.clone(), f.rls)]);
        let mut spec = self.spec.clone();
        if let Some(r) = spec.realtime.as_mut() {
            r.tables = vec![e.name.clone()];
        }
        match crate::changes::realtime_deletes(&spec, engine, Some(&security))
            .get(&e.name)
            .copied()
        {
            Some("keys") => RealtimeDeletes::Keys,
            _ => RealtimeDeletes::None,
        }
    }

    fn columns(&self, e: &Event, record: Option<&Map<String, Value>>) -> Value {
        match self.facts.get(&e.name) {
            Some(f) => f
                .columns
                .iter()
                .map(|(name, kind)| json!({ "name": name, "type": kind }))
                .collect(),
            None => record.map_or_else(Value::default, |r| {
                r.keys()
                    .map(|name| json!({ "name": name, "type": null }))
                    .collect()
            }),
        }
    }

    /// What subscriber `s` gets of event `e` with the row its check returned (`checked`, for
    /// inserts and updates): the bindings it matches and the frame's data; none: nothing.
    fn frame(
        &self,
        s: &Snapshot,
        e: &Event,
        checked: Option<&Map<String, Value>>,
    ) -> Option<(Vec<u32>, Value)> {
        let rule = realtime_table(self.spec, &e.name, self.postgres())?;
        if !self.admits(s)
            || !s
                .bindings
                .iter()
                .any(|b| b.wants(e.kind, &e.schema, &e.table))
        {
            return None;
        }
        let facts = self.facts.get(&e.name);
        let selectable = |row: &Map<String, Value>| match facts {
            Some(f) => pick(row, f.columns.iter().map(|(c, _)| c.clone())),
            None => row.clone(),
        };
        let key_of = |row: &Map<String, Value>| -> Option<Map<String, Value>> {
            let key: Vec<String> = match facts {
                Some(f) => f.key.clone(),
                None => e.key.as_ref()?.keys().cloned().collect(),
            };
            let picked = selectable(&pick(row, key));
            (!picked.is_empty()).then_some(picked)
        };
        let (record, old_record) = match e.kind {
            ChangeType::Truncate => return None,
            ChangeType::Delete => {
                if self.deletes(e) != RealtimeDeletes::Keys {
                    return None;
                }
                let key = e.old.as_ref().or(e.key.as_ref()).and_then(key_of)?;
                (None, Some(key))
            }
            ChangeType::Insert | ChangeType::Update => {
                let record = if self.postgres() {
                    checked?.clone()
                } else {
                    let row = e.record.as_ref()?;
                    if !matches!(rule, Decider::Rule(r) if rule_allows(r, &s.claims, row)) {
                        return None;
                    }
                    row.clone()
                };
                let old = (e.kind == ChangeType::Update).then(|| {
                    let logged = e.old.as_ref().or(e.key.as_ref());
                    match facts {
                        // Old values could predate visibility: the key only.
                        Some(f) if f.rls => logged.and_then(key_of),
                        Some(_) => logged.map(selectable),
                        None => logged.and_then(key_of),
                    }
                });
                (Some(record), old.flatten())
            }
        };
        let filtered = if e.kind == ChangeType::Delete {
            old_record.as_ref()
        } else {
            record.as_ref()
        };
        let ids: Vec<u32> = s
            .bindings
            .iter()
            .filter(|b| b.wants(e.kind, &e.schema, &e.table) && b.passes(filtered))
            .map(|b| b.id)
            .collect();
        if ids.is_empty() {
            return None;
        }
        let columns = self.columns(e, record.as_ref());
        Some((ids, data(e, record.as_ref(), old_record.as_ref(), &columns)))
    }

    /// The steps the subscribers need for the events: one per (table, claims set) with the
    /// rows of the table's inserts and updates any of them asks for.
    fn plan(&self, subscribers: &[Snapshot], events: &[(usize, &Event)]) -> Vec<Step> {
        let mut by: BTreeMap<(String, String), BTreeSet<usize>> = BTreeMap::new();
        for (i, e) in events {
            if !matches!(e.kind, ChangeType::Insert | ChangeType::Update)
                || e.key.is_none()
                || realtime_table(self.spec, &e.name, true).is_none()
            {
                continue;
            }
            for s in subscribers {
                if self.admits(s)
                    && s.bindings
                        .iter()
                        .any(|b| b.wants(e.kind, &e.schema, &e.table))
                {
                    by.entry((e.name.clone(), s.claims.json().to_owned()))
                        .or_default()
                        .insert(*i);
                }
            }
        }
        by.into_iter()
            .map(|((name, claims), events)| Step {
                name,
                claims,
                events: events.into_iter().collect(),
            })
            .collect()
    }

    /// Checks `events` for `subscribers` and hands the frames to the hub; the subscribers whose
    /// claims changed meanwhile, with the events they still need checked.
    async fn deliver(
        &mut self,
        subscribers: &[Snapshot],
        events: &[Event],
        wanted: &[(usize, Vec<u64>)],
    ) -> HashMap<u64, Vec<usize>> {
        let only: Option<HashMap<u64, HashSet<usize>>> = (!wanted.is_empty()).then(|| {
            let mut m: HashMap<u64, HashSet<usize>> = HashMap::new();
            for (event, ids) in wanted {
                for id in ids {
                    m.entry(*id).or_default().insert(*event);
                }
            }
            m
        });
        let wants = |id: u64, event: usize| {
            only.as_ref()
                .is_none_or(|m| m.get(&id).is_some_and(|e| e.contains(&event)))
        };
        let mut checked: HashMap<(String, String), Checked> = HashMap::new();
        if let Checker::Postgres { runner, target } = self.checker {
            let indexed: Vec<(usize, &Event)> = events
                .iter()
                .enumerate()
                .filter(|(i, _)| subscribers.iter().any(|s| wants(s.id, *i)))
                .collect();
            let steps = self.plan(subscribers, &indexed);
            let room = self.limits.steps.saturating_sub(self.steps);
            let run = &steps[..steps.len().min(room)];
            self.steps += run.len();
            let results =
                run_steps((runner, target), &self.limits, (events, &self.facts), run).await;
            for (step, result) in steps.iter().zip(
                results
                    .into_iter()
                    .chain(std::iter::repeat(Checked::Failed)),
            ) {
                checked.insert((step.name.clone(), step.claims.clone()), result);
            }
        }
        let mut last_sent: HashMap<u64, usize> = HashMap::new();
        for (i, e) in events.iter().enumerate() {
            for s in subscribers {
                if !wants(s.id, i) || self.behind.contains(&s.id) {
                    continue;
                }
                let row = if self.postgres()
                    && matches!(e.kind, ChangeType::Insert | ChangeType::Update)
                {
                    match checked.get(&(e.name.clone(), s.claims.json().to_owned())) {
                        Some(Checked::Rows(rows)) => rows.get(&i),
                        Some(Checked::Failed) => {
                            self.behind.insert(s.id);
                            continue;
                        }
                        Some(Checked::Denied) | None => continue,
                    }
                } else {
                    None
                };
                let Some((ids, data)) = self.frame(s, e, row) else {
                    continue;
                };
                match self
                    .hub
                    .deliver(s.id, s.generation, Outgoing::Change { ids, data })
                {
                    Delivery::Sent => {
                        self.sent += 1;
                        last_sent.insert(s.id, i);
                    }
                    Delivery::Stale | Delivery::Expired | Delivery::Dropped | Delivery::Closed => {}
                }
            }
        }
        // Whose claims changed since the snapshot: everything after its last send is checked
        // again with the new claims (what was sent went under claims still current then).
        let mut again: HashMap<u64, Vec<usize>> = HashMap::new();
        for s in subscribers {
            let Some(now) = self.hub.snapshot_of(s.id) else {
                continue;
            };
            if now.generation != s.generation && !self.behind.contains(&s.id) {
                let from = last_sent.get(&s.id).map_or(0, |i| i + 1);
                let rest: Vec<usize> = (from..events.len()).filter(|i| wants(s.id, *i)).collect();
                if !rest.is_empty() {
                    again.insert(s.id, rest);
                }
            }
        }
        again
    }
}

/// Checks a batch of a stream's events (as ADR-0128 reads them, in cursor order) for every
/// subscriber of the stream in `hub` and hands each the rows it may read. Events are handled in
/// chunks; when the pass's step budget runs out the rest waits (`complete` false, `through` the
/// last handled event).
#[allow(clippy::too_many_lines)] // the guards, the chunks, the second round: one sequence
pub async fn fan_out(
    hub: &Hub,
    stream: &StreamKey,
    spec: &ChangeStream,
    checker: Checker<'_>,
    events: &[Value],
    limits: Limits,
) -> FanOut {
    let mut out = FanOut {
        complete: true,
        ..FanOut::default()
    };
    let subscribers = hub.snapshot(stream);
    if subscribers.is_empty() || events.is_empty() {
        out.through = events
            .last()
            .and_then(|e| e["cursor"].as_str())
            .map(str::to_owned);
        return out;
    }
    if let Checker::Postgres { runner, target } = checker
        && !runner.checks_claims(target.node).await
    {
        // Never unchecked (§6): the stream's subscribers learn they miss events.
        hub.close_stream(stream, CloseReason::ChecksBehind);
        out.error = Some(format!(
            "the runner does not report the capability {}; realtime changes are not delivered",
            crate::changes::QUERY_CLAIMS
        ));
        out.through = events
            .last()
            .and_then(|e| e["cursor"].as_str())
            .map(str::to_owned);
        return out;
    }
    let mut pass = Pass {
        hub,
        spec,
        checker,
        limits,
        facts: HashMap::new(),
        steps: 0,
        sent: 0,
        behind: HashSet::new(),
    };
    let postgres = pass.postgres();
    let parsed: Vec<(String, Option<Event>)> = events
        .iter()
        .filter_map(|v| {
            let cursor = v["cursor"].as_str()?.to_owned();
            Some((cursor, Event::parse(v, postgres)))
        })
        .collect();
    for chunk in parsed.chunks(limits.chunk.max(1)) {
        let through = chunk.last().map(|(c, _)| c.clone());
        let chunk: Vec<Event> = chunk.iter().filter_map(|(_, e)| e.clone()).collect();
        let chunk = coalesce(chunk);
        let subscribers = hub.snapshot(stream);
        if subscribers.is_empty() {
            out.through = through;
            continue;
        }
        // TRUNCATE is not delivered; its subscribers reload (§1).
        for e in chunk.iter().filter(|e| e.kind == ChangeType::Truncate) {
            for s in &subscribers {
                if realtime_table(spec, &e.name, postgres).is_some()
                    && pass.admits(s)
                    && s.bindings.iter().any(|b| {
                        b.schema == e.schema && b.table.as_deref().is_none_or(|t| t == e.table)
                    })
                {
                    hub.notify(s.id, "refetch", json!({ "reason": "truncate" }));
                }
            }
        }
        if let Checker::Postgres { runner, target } = checker {
            let names: BTreeSet<String> = chunk.iter().map(|e| e.name.clone()).collect();
            if let Err(error) = load_facts((runner, target), &limits, &names, &mut pass.facts).await
            {
                tracing::debug!(error, "cannot read the tables of a realtime check");
                out.complete = false;
                break;
            }
            let needed = pass
                .plan(&subscribers, &chunk.iter().enumerate().collect::<Vec<_>>())
                .len();
            if pass.steps > 0 && pass.steps + needed > limits.steps {
                out.complete = false;
                break;
            }
        }
        let again = pass.deliver(&subscribers, &chunk, &[]).await;
        if !again.is_empty() {
            // Checked again, once, with the claims they have now; a second change discards.
            let fresh: Vec<Snapshot> = again.keys().filter_map(|id| hub.snapshot_of(*id)).collect();
            let mut wanted: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
            for (id, events) in &again {
                for e in events {
                    wanted.entry(*e).or_default().push(*id);
                }
            }
            let wanted: Vec<(usize, Vec<u64>)> = wanted.into_iter().collect();
            let _ = pass.deliver(&fresh, &chunk, &wanted).await;
        }
        for id in pass.behind.drain() {
            hub.close(id, CloseReason::ChecksBehind);
        }
        out.through = through;
    }
    if !pass.facts.is_empty() {
        // What the instance said of the tables' RLS: tables without it are reported (§2).
        hub.record_row_security(stream, pass.facts.iter().map(|(t, f)| (t.clone(), f.rls)));
    }
    out.sent = pass.sent;
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use opngw_core::manifest::RealtimeChanges;

    use super::super::{Binding, Claims};
    use super::*;

    #[allow(clippy::needless_pass_by_value)] // called with json! literals
    fn event(cursor: u64, kind: &str, table: &str, id: i64, record: Value) -> Value {
        json!({
            "cursor": format!("{cursor:016x}"),
            "type": kind,
            "schema": "main",
            "table": table,
            "commit_timestamp": "2026-12-08T00:00:00.000Z",
            "primary_key": { "id": id },
            "record": record,
            "old_record": if kind == "DELETE" { json!({ "id": id }) } else { Value::Null },
        })
    }

    fn sqlite_spec(anon: bool) -> ChangeStream {
        ChangeStream {
            realtime: Some(RealtimeChanges {
                tables: vec![
                    "notes".into(),
                    "posts".into(),
                    "tags".into(),
                    "plain".into(),
                ],
                anon,
                rules: [
                    ("notes".to_owned(), RealtimeRule::Owner("user_id".into())),
                    ("posts".to_owned(), RealtimeRule::All),
                    ("tags".to_owned(), RealtimeRule::Scope("tags:read".into())),
                ]
                .into(),
                ..RealtimeChanges::default()
            }),
            ..ChangeStream::default()
        }
    }

    fn claims(sub: &str, scopes: &[&str]) -> Claims {
        Claims::new(json!({ "sub": sub, "scopes": scopes }).as_object().unwrap())
    }

    fn all(table: &str) -> Vec<Binding> {
        vec![Binding::new(7, ("*", "main", Some(table)), None).unwrap()]
    }

    fn records(s: &mut super::super::Subscription) -> Vec<Value> {
        std::iter::from_fn(|| s.try_recv())
            .filter_map(|f| match f {
                Outgoing::Change { data, .. } => Some(data),
                Outgoing::Notice { .. } => None,
            })
            .collect()
    }

    fn stream() -> StreamKey {
        (Uuid::nil(), "production".into(), "db".into())
    }

    #[test]
    fn events_of_one_row_coalesce_into_the_last() {
        let events: Vec<Event> = [
            event(1, "INSERT", "notes", 1, json!({ "id": 1, "v": 1 })),
            event(2, "INSERT", "notes", 2, json!({ "id": 2 })),
            event(3, "UPDATE", "notes", 1, json!({ "id": 1, "v": 2 })),
            event(4, "UPDATE", "posts", 1, json!({ "id": 1 })),
            event(5, "DELETE", "notes", 2, Value::Null),
        ]
        .iter()
        .filter_map(|v| Event::parse(v, false))
        .collect();
        let kept: Vec<(String, &str)> = coalesce(events)
            .iter()
            .map(|e| (e.cursor.clone(), e.kind.as_str()))
            .collect();
        assert_eq!(
            kept,
            [
                (format!("{:016x}", 3), "UPDATE"),
                (format!("{:016x}", 4), "UPDATE"),
                (format!("{:016x}", 5), "DELETE"),
            ]
        );
    }

    /// ADR-0170 §2, SQLite: `owner`, `scope` and `all` on the row as read, no rule no
    /// realtime, `anon` only when allowed, deletes by the rule's default.
    #[tokio::test]
    async fn sqlite_rules_decide_per_subscriber() {
        let hub = Hub::default();
        let tables = ["notes", "posts", "tags", "plain"];
        let bindings: Vec<Binding> = tables
            .iter()
            .enumerate()
            .map(|(i, t)| {
                Binding::new(u32::try_from(i).unwrap(), ("*", "main", Some(t)), None).unwrap()
            })
            .collect();
        let mut alice = hub.subscribe(stream(), claims("alice", &[]), bindings.clone(), None);
        let mut bob = hub.subscribe(
            stream(),
            claims("bob", &["tags:read"]),
            bindings.clone(),
            None,
        );
        let mut anon = hub.subscribe(stream(), Claims::anon(), bindings, None);
        let events = vec![
            event(
                1,
                "INSERT",
                "notes",
                1,
                json!({ "id": 1, "user_id": "alice" }),
            ),
            event(
                2,
                "INSERT",
                "notes",
                2,
                json!({ "id": 2, "user_id": "bob" }),
            ),
            event(3, "INSERT", "posts", 1, json!({ "id": 1 })),
            event(4, "INSERT", "tags", 1, json!({ "id": 1 })),
            event(5, "INSERT", "plain", 1, json!({ "id": 1 })),
            event(6, "DELETE", "notes", 9, Value::Null),
            event(7, "DELETE", "posts", 9, Value::Null),
            // The row is gone since the event: nothing to send.
            event(8, "UPDATE", "posts", 2, Value::Null),
        ];
        let out = fan_out(
            &hub,
            &stream(),
            &sqlite_spec(false),
            Checker::Sqlite,
            &events,
            Limits::default(),
        )
        .await;
        assert!(out.complete && out.error.is_none());
        assert_eq!(out.through.as_deref(), Some("0000000000000008"));
        let seen = |s: &mut super::super::Subscription| {
            records(s)
                .iter()
                .map(|d| {
                    format!(
                        "{} {} {}",
                        d["type"].as_str().unwrap(),
                        d["table"].as_str().unwrap(),
                        d["record"]["id"]
                            .as_i64()
                            .or(d["old_record"]["id"].as_i64())
                            .unwrap()
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            seen(&mut alice),
            ["INSERT notes 1", "INSERT posts 1", "DELETE posts 9"]
        );
        assert_eq!(
            seen(&mut bob),
            [
                "INSERT notes 2",
                "INSERT posts 1",
                "INSERT tags 1",
                "DELETE posts 9"
            ]
        );
        assert!(seen(&mut anon).is_empty(), "anon is off");
        // With anon on, `all` reaches subscribers without a token; owner rules never.
        let mut anon = hub.subscribe(
            stream(),
            Claims::anon(),
            all("posts").into_iter().chain(all("notes")).collect(),
            None,
        );
        fan_out(
            &hub,
            &stream(),
            &sqlite_spec(true),
            Checker::Sqlite,
            &events[..3],
            Limits::default(),
        )
        .await;
        assert_eq!(seen(&mut anon), ["INSERT posts 1"]);
    }

    /// ADR-0170 §2: an `access_token` refresh during a check discards what the old claims
    /// decided; the events are checked again with the new claims.
    #[tokio::test]
    #[allow(clippy::too_many_lines)] // the runner double and its scenario
    async fn checks_under_old_claims_are_discarded() {
        struct Swap<'a> {
            hub: &'a Hub,
            id: Mutex<Option<u64>>,
            calls: Mutex<Vec<String>>,
        }
        #[async_trait]
        impl QueryRunner for Swap<'_> {
            async fn query(
                &self,
                _: Uuid,
                query: Query,
                _: Duration,
            ) -> Result<QueryAnswer, String> {
                let step = query.steps.first().cloned().unwrap_or_default();
                if step.role.is_empty() {
                    // The facts: one table, RLS on, columns id and owner.
                    return Ok(QueryAnswer {
                        steps: vec![opngw_proto::runner::QueryStepAnswer {
                            rows: vec![opngw_proto::runner::QueryRow {
                                values: [
                                    "public.todos",
                                    "true",
                                    r#"[["id","integer"],["owner","text"]]"#,
                                    r#"["id"]"#,
                                ]
                                .into_iter()
                                .map(|t| QueryValue {
                                    null: false,
                                    text: t.into(),
                                })
                                .collect(),
                            }],
                            ..Default::default()
                        }],
                        ..QueryAnswer::default()
                    });
                }
                self.calls.lock().unwrap().push(step.claims.clone());
                // While the first check runs, the subscriber refreshes to another role.
                if let Some(id) = self.id.lock().unwrap().take() {
                    let fresh = Claims::new(
                        json!({ "sub": "u1", "role": "reader" })
                            .as_object()
                            .unwrap(),
                    );
                    self.hub.update_claims(id, fresh).unwrap();
                }
                // Every claims set sees the row; what matters is under which claims it was sent.
                let steps = query
                    .steps
                    .iter()
                    .map(|s| opngw_proto::runner::QueryStepAnswer {
                        rows: vec![opngw_proto::runner::QueryRow {
                            values: ["1", "1", &s.claims]
                                .into_iter()
                                .map(|t| QueryValue {
                                    null: false,
                                    text: t.into(),
                                })
                                .collect(),
                        }],
                        ..Default::default()
                    })
                    .collect();
                Ok(QueryAnswer {
                    steps,
                    ..QueryAnswer::default()
                })
            }

            async fn checks_claims(&self, _: Uuid) -> bool {
                true
            }
        }
        let hub = Hub::default();
        let old = Claims::new(json!({ "sub": "u1", "role": "admin" }).as_object().unwrap());
        let mut s = hub.subscribe(
            stream(),
            old,
            vec![Binding::new(1, ("*", "public", Some("todos")), None).unwrap()],
            None,
        );
        let runner = Swap {
            hub: &hub,
            id: Mutex::new(Some(s.id)),
            calls: Mutex::default(),
        };
        let target = PgTarget {
            node: Uuid::nil(),
            workload: "w".into(),
            database: "d".into(),
            user: "d_realtime".into(),
            role: "d_app".into(),
        };
        let spec = ChangeStream {
            realtime: Some(RealtimeChanges::default()),
            ..ChangeStream::default()
        };
        let mut e = event(
            1,
            "INSERT",
            "todos",
            1,
            json!({ "id": 1, "owner": "logged" }),
        );
        e["schema"] = json!("public");
        let out = fan_out(
            &hub,
            &stream(),
            &spec,
            Checker::Postgres {
                runner: &runner,
                target: &target,
            },
            &[e],
            Limits::default(),
        )
        .await;
        assert_eq!(out.sent, 1);
        let calls = runner.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2, "checked again: {calls:?}");
        assert!(calls[0].contains("admin") && calls[1].contains("reader"));
        let got = records(&mut s);
        assert_eq!(got.len(), 1);
        assert!(
            got[0]["record"]["owner"]
                .as_str()
                .unwrap()
                .contains("reader"),
            "{got:?}"
        );
    }
}
