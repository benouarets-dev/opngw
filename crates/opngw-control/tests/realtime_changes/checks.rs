//! Realtime changes, the checks per subscriber and the tail (ADR-0170 §2–§5, §8), against a real
//! PostgreSQL server (`OPNGW_TEST_POSTGRES_URL`, as the store tests; the PostgreSQL tests are
//! skipped without it).
//!
//! The runner is a double that runs `Query` steps exactly as opngw-agent's `pgquery` does: it
//! logs in as the query's user (`<database>_realtime`, created by the start script's own
//! [`postgres_realtime_sql`]), `BEGIN READ ONLY`, per step `SET LOCAL ROLE`, the claims as
//! `request.jwt.claims` with `set_config(…, true)`, the statement with its parameters bound in
//! text format, `RESET ROLE` and empty claims between steps, a failing step ends the answer,
//! `statement_timeout` at least one second, `ROLLBACK`. The policies call ADR-0129's `auth.*`
//! helpers, created from [`POSTGRES_AUTH_FUNCTIONS`].

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use opngw_control::changes::{ChangeType, Row, event, postgres::cursor};
use opngw_control::realtime_changes::tail::{self, Feed, Memory, Outcome, Tail};
use opngw_control::realtime_changes::{
    Binding, Checker, Claims, CloseReason, FanOut, Hub, Limits, Outgoing, PgTarget, QueryRunner,
    StreamKey, Subscription, fan_out,
};
use opngw_control::store::ChangeStore as _;
use opngw_core::manifest::{
    ChangeStream, POSTGRES_AUTH_FUNCTIONS, RealtimeChanges, RealtimeDeletes, RealtimeRule,
    postgres_names, postgres_realtime_sql,
};
use opngw_proto::runner::{Query, QueryAnswer, QueryRow, QueryStepAnswer, QueryValue};
use sqlx::{Connection as _, Executor as _, Row as _};

use super::*;

mod socket;
mod warnings;

/// Hook run by the runner double after a check step ran and before it answers.
type Hook = Box<dyn FnMut() + Send>;

/// The runner double (see the module's documentation).
struct PgRunner {
    admin: Url,
    password: String,
    claims: AtomicBool,
    delay: Mutex<Option<Duration>>,
    hook: Mutex<Option<Hook>>,
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[async_trait]
impl QueryRunner for PgRunner {
    async fn query(&self, _: Uuid, query: Query, wait: Duration) -> Result<QueryAnswer, String> {
        // Only the checks are late; the facts of the tables answer at once.
        let delay = (*self.delay.lock().unwrap())
            .filter(|_| query.steps.iter().any(|s| !s.role.is_empty()));
        let run = async {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            self.run(&query).await
        };
        let answer = tokio::time::timeout(wait, run)
            .await
            .map_err(|_| "the runner did not answer in time".to_owned())??;
        // Checks (steps with a role) are where claims may change in flight.
        if query.steps.iter().any(|s| !s.role.is_empty())
            && let Some(hook) = self.hook.lock().unwrap().as_mut()
        {
            hook();
        }
        Ok(answer)
    }

    async fn checks_claims(&self, _: Uuid) -> bool {
        self.claims.load(Ordering::SeqCst)
    }
}

impl PgRunner {
    async fn run(&self, query: &Query) -> Result<QueryAnswer, String> {
        let mut url = self.admin.clone();
        url.set_username(&query.user).unwrap();
        url.set_password(Some(&self.password)).unwrap();
        url.set_path(&query.database);
        let mut conn = sqlx::PgConnection::connect(url.as_str())
            .await
            .map_err(|e| e.to_string())?;
        conn.execute(sqlx::AssertSqlSafe(format!(
            "SET statement_timeout = {}; SET lock_timeout = 3000",
            query.timeout_ms.max(1000)
        )))
        .await
        .map_err(|e| e.to_string())?;
        conn.execute(if query.write {
            "BEGIN"
        } else {
            "BEGIN READ ONLY"
        })
        .await
        .map_err(|e| e.to_string())?;
        assert!(query.sql.is_empty(), "realtime checks send only steps");
        let mut answer = QueryAnswer::default();
        for (i, step) in query.steps.iter().enumerate() {
            if i > 0 {
                conn.execute("RESET ROLE; SELECT set_config('request.jwt.claims', '', true)")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let result: Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> = async {
                if !step.role.is_empty() {
                    conn.execute(sqlx::AssertSqlSafe(format!(
                        "SET LOCAL ROLE {}",
                        quoted(&step.role)
                    )))
                    .await?;
                }
                if !step.claims.is_empty() {
                    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
                        .bind(&step.claims)
                        .execute(&mut conn)
                        .await?;
                }
                let mut statement = sqlx::query(sqlx::AssertSqlSafe(step.sql.clone()));
                for p in &step.params {
                    statement = statement.bind((!p.null).then(|| p.text.clone()));
                }
                statement.fetch_all(&mut conn).await
            }
            .await;
            let mut out = QueryStepAnswer::default();
            match result {
                Ok(rows) => {
                    out.command = format!("SELECT {}", rows.len());
                    out.rows = rows
                        .iter()
                        .map(|row| QueryRow {
                            values: (0..row.len())
                                .map(|c| {
                                    let text: Option<String> = row.try_get(c).unwrap();
                                    QueryValue {
                                        null: text.is_none(),
                                        text: text.unwrap_or_default(),
                                    }
                                })
                                .collect(),
                        })
                        .collect();
                    answer.steps.push(out);
                }
                Err(error) => {
                    let db = error.as_database_error();
                    out.sqlstate = db
                        .and_then(sqlx::error::DatabaseError::code)
                        .map_or_else(|| "XX000".into(), std::borrow::Cow::into_owned);
                    out.message = error.to_string();
                    answer.steps.push(out);
                    break;
                }
            }
        }
        let _ = conn.execute("ROLLBACK").await;
        Ok(answer)
    }
}

/// A throwaway database `opngw_test_<uuid>` with the roles of an instance that opted in: the
/// application role, `<database>_realtime` from the start script, schema `auth` with ADR-0129's
/// helpers.
struct TestDb {
    server: sqlx::PgConnection,
    db: sqlx::PgConnection,
    name: String,
    runner: PgRunner,
    target: PgTarget,
}

impl TestDb {
    async fn new() -> Option<Self> {
        let admin = std::env::var("OPNGW_TEST_POSTGRES_URL").ok()?;
        let name = format!("opngw_test_{}", Uuid::now_v7().simple());
        let (_, _, app) = postgres_names(&name);
        let realtime = opngw_core::manifest::postgres_realtime_role(&name);
        let mut server = sqlx::PgConnection::connect(&admin).await.unwrap();
        for sql in [
            format!("CREATE DATABASE {name}"),
            format!("CREATE ROLE {app} NOLOGIN NOBYPASSRLS"),
        ] {
            server.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
        }
        let mut url = Url::parse(&admin).unwrap();
        url.set_path(&name);
        let mut db = sqlx::PgConnection::connect(url.as_str()).await.unwrap();
        db.execute(sqlx::AssertSqlSafe(postgres_realtime_sql(&name)))
            .await
            .unwrap();
        // The image trusts the container's loopback; this server wants a password.
        let password = Uuid::new_v4().simple().to_string();
        db.execute(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE {realtime} PASSWORD '{password}'; CREATE SCHEMA auth; \
             GRANT USAGE ON SCHEMA auth TO {app}; GRANT USAGE ON SCHEMA public TO {app}"
        )))
        .await
        .unwrap();
        for (_, sql) in POSTGRES_AUTH_FUNCTIONS {
            db.execute(sql).await.unwrap();
        }
        Some(Self {
            server,
            db,
            target: PgTarget {
                node: Uuid::nil(),
                workload: "w".into(),
                database: name.clone(),
                user: realtime,
                role: app,
            },
            runner: PgRunner {
                admin: Url::parse(&admin).unwrap(),
                password,
                claims: AtomicBool::new(true),
                delay: Mutex::new(None),
                hook: Mutex::new(None),
            },
            name,
        })
    }

    async fn sql(&mut self, sql: &str) {
        let app = &self.target.role;
        self.db
            .execute(sqlx::AssertSqlSafe(sql.replace("{app}", app)))
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn checker(&self) -> Checker<'_> {
        Checker::Postgres {
            runner: &self.runner,
            target: &self.target,
        }
    }

    async fn drop(mut self) {
        let _ = self.db.close().await;
        let name = &self.name;
        let (app, realtime) = (&self.target.role, &self.target.user);
        for sql in [
            format!("DROP DATABASE {name} WITH (FORCE)"),
            format!("DROP ROLE {realtime}"),
            format!("DROP ROLE {app}"),
        ] {
            self.server.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
        }
    }
}

fn stream() -> StreamKey {
    (Uuid::nil(), "production".into(), "db".into())
}

#[allow(clippy::needless_pass_by_value)] // called with json! literals
fn row(value: Value) -> Row {
    value.as_object().cloned()
}

/// An event as ADR-0128 decodes it, with the logged payload.
fn change(n: u64, kind: ChangeType, table: &str, id: i64, record: Value, old: Value) -> Value {
    event(
        ("db", "postgres", &cursor(0x100 + n, 0)),
        (kind, "public", table),
        1_700_000_000_000,
        (row(json!({ "id": id.to_string() })), row(record), row(old)),
    )
}

fn insert(n: u64, table: &str, id: i64, record: Value) -> Value {
    change(n, ChangeType::Insert, table, id, record, Value::Null)
}

fn user(sub: &str) -> Claims {
    Claims::new(
        json!({ "sub": sub, "role": "authenticated", "iss": "https://id.example" })
            .as_object()
            .unwrap(),
    )
}

fn binding(table: &str, filter: Option<&str>) -> Vec<Binding> {
    vec![Binding::new(1, ("*", "public", Some(table)), filter).unwrap()]
}

fn spec(deletes: &[(&str, RealtimeDeletes)]) -> ChangeStream {
    ChangeStream {
        realtime: Some(RealtimeChanges {
            deletes: deletes.iter().map(|(t, d)| ((*t).to_owned(), *d)).collect(),
            ..RealtimeChanges::default()
        }),
        ..ChangeStream::default()
    }
}

/// The changes a subscriber got, and its notices' codes.
fn drain(s: &mut Subscription) -> (Vec<Value>, Vec<&'static str>) {
    let (mut changes, mut notices) = (Vec::new(), Vec::new());
    while let Some(frame) = s.try_recv() {
        match frame {
            Outgoing::Change { data, .. } => changes.push(data),
            Outgoing::Notice { code, .. } => notices.push(code),
        }
    }
    (changes, notices)
}

async fn fan(hub: &Hub, spec: &ChangeStream, checker: Checker<'_>, events: &[Value]) -> FanOut {
    fan_out(hub, &stream(), spec, checker, events, Limits::default()).await
}

/// ADR-0170 §2, §8 (leaks): each subscriber gets only the rows its policies let it read, as
/// read under its claims; filters cannot widen that; column privileges strip columns;
/// `old_record` is cut to the key on RLS tables; DELETE follows the default and the override.
#[tokio::test]
async fn subscribers_get_only_rows_their_policies_let_them_read() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE TABLE todos (id bigint PRIMARY KEY, owner_id text, title text, secret text); \
         ALTER TABLE todos ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY own ON todos FOR SELECT TO {app} USING (owner_id = auth.uid()); \
         GRANT SELECT (id, owner_id, title) ON todos TO {app}; \
         CREATE TABLE tags (id bigint PRIMARY KEY, name text); GRANT SELECT ON tags TO {app}; \
         INSERT INTO todos VALUES (1, 'alice', 'milk', 's1'), (2, 'bob', 'eggs', 's2'); \
         INSERT INTO tags VALUES (1, 'red')",
    )
    .await;
    let hub = Hub::default();
    let mut alice = hub.subscribe(stream(), user("alice"), binding("todos", None), None);
    let mut bob = hub.subscribe(stream(), user("bob"), binding("todos", None), None);
    // A filter on someone else's rows does not widen what bob may read.
    let mut widened = hub.subscribe(
        stream(),
        user("bob"),
        binding("todos", Some("owner_id=eq.alice")),
        None,
    );
    let events = [
        insert(
            1,
            "todos",
            1,
            json!({ "id": "1", "owner_id": "alice", "title": "milk", "secret": "s1" }),
        ),
        insert(
            2,
            "todos",
            2,
            json!({ "id": "2", "owner_id": "bob", "title": "eggs", "secret": "s2" }),
        ),
    ];
    let out = fan(&hub, &spec(&[]), t.checker(), &events).await;
    assert!(out.complete && out.error.is_none(), "{out:?}");
    let (got, _) = drain(&mut alice);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        got[0]["record"],
        json!({ "id": "1", "owner_id": "alice", "title": "milk" }),
        "the row as read, without the column the role may not select"
    );
    assert_eq!(
        got[0]["columns"],
        json!([{ "name": "id", "type": "bigint" }, { "name": "owner_id", "type": "text" }, { "name": "title", "type": "text" }])
    );
    assert_eq!(got[0]["type"], "INSERT");
    assert_eq!(got[0]["cursor"], cursor(0x101, 0).as_str());
    let (got, _) = drain(&mut bob);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["record"]["id"], "2");
    assert!(drain(&mut widened).0.is_empty(), "a filter cannot widen");

    // UPDATE on an RLS table: old_record is the key only.
    let update = change(
        3,
        ChangeType::Update,
        "todos",
        1,
        json!({ "id": "1", "owner_id": "alice", "title": "milk", "secret": "s1" }),
        json!({ "id": "1", "owner_id": "alice", "title": "old title", "secret": "old" }),
    );
    fan(&hub, &spec(&[]), t.checker(), &[update]).await;
    let (got, _) = drain(&mut alice);
    assert_eq!(got[0]["old_record"], json!({ "id": "1" }));
    assert!(drain(&mut bob).0.is_empty(), "nothing delivered");

    // DELETE: none on RLS tables by default, keys without RLS, and the override.
    let mut tags = hub.subscribe(stream(), user("carol"), binding("tags", None), None);
    let deletes = [
        change(
            4,
            ChangeType::Delete,
            "todos",
            1,
            Value::Null,
            json!({ "id": "1" }),
        ),
        change(
            5,
            ChangeType::Delete,
            "tags",
            1,
            Value::Null,
            json!({ "id": "1" }),
        ),
    ];
    fan(&hub, &spec(&[]), t.checker(), &deletes).await;
    assert!(
        drain(&mut alice).0.is_empty(),
        "no deletes on RLS tables by default"
    );
    let (got, _) = drain(&mut tags);
    assert_eq!((got.len(), got[0]["type"].as_str()), (1, Some("DELETE")));
    assert_eq!(got[0]["old_record"], json!({ "id": "1" }));
    fan(
        &hub,
        &spec(&[
            ("public.todos", RealtimeDeletes::Keys),
            ("public.tags", RealtimeDeletes::None),
        ]),
        t.checker(),
        &deletes,
    )
    .await;
    for s in [&mut alice, &mut bob] {
        let (got, _) = drain(s);
        assert_eq!(
            got.len(),
            1,
            "keys go to every subscriber of the table: {got:?}"
        );
        assert_eq!(
            (got[0]["record"].clone(), got[0]["old_record"].clone()),
            (Value::Null, json!({ "id": "1" }))
        );
    }
    assert!(drain(&mut tags).0.is_empty(), "the override turns them off");
    t.drop().await;
}

/// ADR-0170 §2: the row as visible at check time, never the logged payload; rows written in
/// subtransactions are delivered (no `xmin` matching); a policy on data (membership) is current
/// for every event.
#[tokio::test]
async fn rows_are_checked_as_they_are_now() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE TABLE todos (id bigint PRIMARY KEY, owner_id text, title text); \
         ALTER TABLE todos ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY own ON todos FOR SELECT TO {app} USING (owner_id = auth.uid()); \
         GRANT SELECT ON todos TO {app}; \
         INSERT INTO todos VALUES (3, 'nobody', 'secret title')",
    )
    .await;
    let hub = Hub::default();
    let mut alice = hub.subscribe(stream(), user("alice"), binding("todos", None), None);
    let logged = insert(
        1,
        "todos",
        3,
        json!({ "id": "3", "owner_id": "nobody", "title": "secret title" }),
    );
    fan(&hub, &spec(&[]), t.checker(), std::slice::from_ref(&logged)).await;
    assert!(drain(&mut alice).0.is_empty(), "secret at check time");
    // Made visible later: only ever the row as visible when checked.
    t.sql("UPDATE todos SET owner_id = 'alice', title = 'public now' WHERE id = 3")
        .await;
    let later = change(
        2,
        ChangeType::Update,
        "todos",
        3,
        json!({ "id": "3", "owner_id": "alice", "title": "public now" }),
        Value::Null,
    );
    fan(&hub, &spec(&[]), t.checker(), std::slice::from_ref(&logged)).await;
    fan(&hub, &spec(&[]), t.checker(), &[later]).await;
    let (got, _) = drain(&mut alice);
    assert_eq!(got.len(), 2);
    for data in &got {
        assert_eq!(data["record"]["title"], "public now");
        assert!(!data.to_string().contains("secret title"), "{data}");
    }

    // Subtransactions: a savepoint and a PL/pgSQL EXCEPTION block.
    t.sql(
        "BEGIN; SAVEPOINT s; INSERT INTO todos VALUES (4, 'alice', 'in a savepoint'); \
         RELEASE SAVEPOINT s; COMMIT; \
         DO $$ BEGIN BEGIN INSERT INTO todos VALUES (5, 'alice', 'in a block'); \
         EXCEPTION WHEN others THEN NULL; END; END $$",
    )
    .await;
    let events = [
        insert(3, "todos", 4, json!({ "id": "4" })),
        insert(4, "todos", 5, json!({ "id": "5" })),
    ];
    fan(&hub, &spec(&[]), t.checker(), &events).await;
    let titles: Vec<Value> = drain(&mut alice)
        .0
        .iter()
        .map(|d| d["record"]["title"].clone())
        .collect();
    assert_eq!(titles, [json!("in a savepoint"), json!("in a block")]);

    // Membership removed mid-stream: the next event is not delivered.
    t.sql(
        "CREATE TABLE members (team text, user_id text); GRANT SELECT ON members TO {app}; \
         CREATE TABLE messages (id bigint PRIMARY KEY, team text, body text); \
         ALTER TABLE messages ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY team ON messages FOR SELECT TO {app} USING (EXISTS (SELECT 1 FROM members m \
           WHERE m.team = messages.team AND m.user_id = auth.uid())); \
         GRANT SELECT ON messages TO {app}; \
         INSERT INTO members VALUES ('red', 'alice'); \
         INSERT INTO messages VALUES (1, 'red', 'hi'), (2, 'red', 'still there?')",
    )
    .await;
    let mut team = hub.subscribe(stream(), user("alice"), binding("messages", None), None);
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(5, "messages", 1, json!({ "id": "1" }))],
    )
    .await;
    assert_eq!(drain(&mut team).0.len(), 1);
    t.sql("DELETE FROM members WHERE user_id = 'alice'").await;
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(6, "messages", 2, json!({ "id": "2" }))],
    )
    .await;
    assert!(drain(&mut team).0.is_empty(), "no longer a member");
    t.drop().await;
}

/// ADR-0170 §1, §2: a role change and token expiry mid-stream stop delivery, also for events
/// already read and checked but not yet sent; a claims update discards checks in flight.
#[tokio::test]
async fn claims_changes_stop_delivery_at_once() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE TABLE drafts (id bigint PRIMARY KEY, body text); \
         ALTER TABLE drafts ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY editors ON drafts FOR SELECT TO {app} \
           USING (auth.jwt() ->> 'team_role' = 'editor'); \
         GRANT SELECT ON drafts TO {app}; \
         INSERT INTO drafts SELECT g, 'draft ' || g FROM generate_series(1, 9) g",
    )
    .await;
    let now = Arc::new(AtomicI64::new(1_000_000_000));
    let clock = Arc::clone(&now);
    let hub = Arc::new(Hub::new(Arc::new(move || clock.load(Ordering::SeqCst))));
    let claims = |role: &str, exp: i64| {
        Claims::new(
            json!({ "sub": "u1", "iss": "https://id.example", "team_role": role, "exp": exp })
                .as_object()
                .unwrap(),
        )
    };
    let exp = 1_000_000 + 3_600;
    let mut s = hub.subscribe(
        stream(),
        claims("editor", exp),
        binding("drafts", None),
        None,
    );
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(1, "drafts", 1, json!({}))],
    )
    .await;
    assert_eq!(drain(&mut s).0.len(), 1);

    // The role changes while the check of the next events is in flight: what the old claims
    // allowed is discarded, the events are checked again and the new claims see nothing.
    let (h, id) = (Arc::clone(&hub), s.id);
    let mut once = Some(claims("viewer", exp));
    *t.runner.hook.lock().unwrap() = Some(Box::new(move || {
        if let Some(c) = once.take() {
            h.update_claims(id, c).unwrap();
        }
    }));
    let out = fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[
            insert(2, "drafts", 2, json!({})),
            insert(3, "drafts", 3, json!({})),
        ],
    )
    .await;
    assert_eq!(out.sent, 0);
    assert!(drain(&mut s).0.is_empty(), "nothing under the old role");
    // And later events stay invisible.
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(4, "drafts", 4, json!({}))],
    )
    .await;
    assert!(drain(&mut s).0.is_empty(), "nothing delivered");

    // Back to editor; the token expires while events are being checked: read and checked, but
    // not sent after exp.
    hub.update_claims(s.id, claims("editor", exp)).unwrap();
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(5, "drafts", 5, json!({}))],
    )
    .await;
    assert_eq!(drain(&mut s).0.len(), 1);
    let clock = Arc::clone(&now);
    *t.runner.hook.lock().unwrap() = Some(Box::new(move || {
        clock.store(exp * 1000, Ordering::SeqCst);
    }));
    let out = fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(6, "drafts", 6, json!({}))],
    )
    .await;
    assert_eq!(out.sent, 0);
    let (got, notices) = drain(&mut s);
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(notices, ["token_expired"]);
    *t.runner.hook.lock().unwrap() = None;
    fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(7, "drafts", 7, json!({}))],
    )
    .await;
    assert!(drain(&mut s).0.is_empty(), "nothing delivered");
    // Without a new token within the grace, it is closed.
    now.store(exp * 1000 + 30_000, Ordering::SeqCst);
    hub.sweep();
    assert_eq!(s.closed(), Some(CloseReason::TokenExpired));
    t.drop().await;
}

/// ADR-0170 §2, §3, §6: a step that times out, a runner that does not answer in time and a
/// runner without `query-claims` deliver nothing unchecked; the budget leaves the rest for the
/// next pass.
#[tokio::test]
async fn failed_or_late_checks_never_deliver_unchecked() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE FUNCTION slow() RETURNS boolean LANGUAGE sql AS 'SELECT pg_sleep(1.5) IS NOT NULL'; \
         CREATE TABLE slow (id bigint PRIMARY KEY); ALTER TABLE slow ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY slow ON slow FOR SELECT TO {app} USING (slow()); \
         GRANT SELECT ON slow TO {app}; INSERT INTO slow VALUES (1); \
         CREATE TABLE open (id bigint PRIMARY KEY); GRANT SELECT ON open TO {app}; \
         INSERT INTO open VALUES (1), (2)",
    )
    .await;
    let hub = Hub::default();
    // The statement timeout cancels the step (57014): behind, closed, nothing sent.
    let mut s = hub.subscribe(stream(), user("u1"), binding("slow", None), None);
    let out = fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(1, "slow", 1, json!({ "id": "1" }))],
    )
    .await;
    assert_eq!(out.sent, 0);
    let (got, notices) = drain(&mut s);
    assert!(got.is_empty(), "nothing delivered");
    assert_eq!(notices, ["checks_behind"]);
    assert_eq!(s.closed(), Some(CloseReason::ChecksBehind));

    // The runner does not answer within the call's limit.
    let mut s = hub.subscribe(stream(), user("u1"), binding("open", None), None);
    let fast = Limits {
        call_wait: Duration::from_millis(300),
        ..Limits::default()
    };
    let events = [insert(2, "open", 1, json!({ "id": "1" }))];
    *t.runner.delay.lock().unwrap() = Some(Duration::from_millis(600));
    let out = fan_out(&hub, &stream(), &spec(&[]), t.checker(), &events, fast).await;
    *t.runner.delay.lock().unwrap() = None;
    assert_eq!(out.sent, 0);
    let (got, notices) = drain(&mut s);
    assert!(got.is_empty(), "nothing delivered");
    assert_eq!(notices, ["checks_behind"]);
    assert_eq!(s.closed(), Some(CloseReason::ChecksBehind));

    // The budget: one step per pass; the second table waits for the next pass.
    let mut s = hub.subscribe(stream(), user("u1"), binding("open", None), None);
    let budget = Limits {
        steps: 1,
        chunk: 1,
        ..Limits::default()
    };
    let events = [
        insert(3, "open", 1, json!({})),
        insert(4, "open", 2, json!({})),
    ];
    let out = fan_out(&hub, &stream(), &spec(&[]), t.checker(), &events, budget).await;
    assert!(!out.complete);
    assert_eq!(out.through.as_deref(), Some(cursor(0x103, 0).as_str()));
    assert_eq!(drain(&mut s).0.len(), 1);
    let out = fan_out(
        &hub,
        &stream(),
        &spec(&[]),
        t.checker(),
        &events[1..],
        budget,
    )
    .await;
    assert!(out.complete);
    assert_eq!(drain(&mut s).0.len(), 1);

    // A runner without `query-claims`: nothing, and the subscribers learn it.
    t.runner.claims.store(false, Ordering::SeqCst);
    let out = fan(
        &hub,
        &spec(&[]),
        t.checker(),
        &[insert(5, "open", 1, json!({}))],
    )
    .await;
    assert!(out.error.as_deref().unwrap().contains("query-claims"));
    let (got, notices) = drain(&mut s);
    assert!(got.is_empty(), "nothing delivered");
    assert_eq!(notices, ["checks_behind"]);
    t.drop().await;
}

/// ADR-0170 §2, §6: SQLite tables need a rule; the manifest refuses one without.
#[test]
fn a_sqlite_realtime_table_without_a_rule_is_refused() {
    let manifest = |rules: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  db:\n    kind: sqlite\n    changes:\n      tables: [notes, posts]\n      realtime:\n        tables: [notes, posts]\n{rules}"
        )
    };
    let refused = opngw_core::manifest::parse(&manifest("        rules: { notes: all }\n"))
        .err()
        .map_or_else(String::new, |e| format!("{e:?}"));
    assert!(refused.contains("posts needs a rule"), "{refused}");
    let parsed = opngw_core::manifest::parse(&manifest(
        "        rules: { notes: { owner: user_id }, posts: all }\n",
    ))
    .unwrap();
    let rules = &parsed.resources["db"]
        .changes
        .as_ref()
        .unwrap()
        .realtime
        .as_ref()
        .unwrap()
        .rules;
    assert_eq!(rules["notes"], RealtimeRule::Owner("user_id".into()));
}

/// A feed in memory with SQLite cursors: what a tail reads.
#[derive(Default)]
struct MemoryFeed {
    events: Vec<Value>,
    prepared: Option<opngw_control::changes::postgres::Slot>,
}

impl MemoryFeed {
    fn push(&mut self, seq: i64, id: i64) {
        self.events.push(event(
            ("db", "sqlite", &opngw_control::changes::sqlite::cursor(seq)),
            (ChangeType::Insert, "main", "posts"),
            0,
            (row(json!({ "id": id })), row(json!({ "id": id })), None),
        ));
    }
}

#[async_trait]
impl Feed for MemoryFeed {
    async fn prepare(&mut self) -> Result<opngw_control::changes::postgres::Slot, String> {
        Ok(self
            .prepared
            .take()
            .unwrap_or(opngw_control::changes::postgres::Slot::Ready))
    }

    async fn read(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<opngw_control::changes::Batch, String> {
        let after = after.unwrap_or("");
        let events: Vec<Value> = self
            .events
            .iter()
            .filter(|e| e["cursor"].as_str().unwrap() > after)
            .take(limit)
            .cloned()
            .collect();
        let cursor_of = |e: Option<&Value>| e.and_then(|e| e["cursor"].as_str()).map(str::to_owned);
        Ok(opngw_control::changes::Batch {
            last: cursor_of(events.last()),
            pending: self.events.len() as u64,
            newest: cursor_of(self.events.last()),
            oldest: cursor_of(self.events.first()),
            oldest_ms: None,
            events,
        })
    }

    async fn advance(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// ADR-0170 §4, §5: the tail's lease and cursor in `database_realtime_tails`: a new tail starts
/// at the head, delivers what follows, resumes from its cursor under another holder, and a
/// reset (an invalidated slot, a log trimmed past the cursor) sends `refetch {reason: reset}`.
#[tokio::test]
async fn the_tail_keeps_its_cursor_under_a_lease() {
    let h = harness(true).await;
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/applications", h.tenant),
        Some(&h.admin),
        // The application row the tail's lease belongs to; the tail itself is driven below.
        Some(json!({ "manifest": super::manifest(false, 1) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let stream: StreamKey = (app_id, "production".into(), "db".into());
    let spec = ChangeStream {
        tables: vec!["posts".into()],
        realtime: Some(RealtimeChanges {
            rules: [("posts".to_owned(), RealtimeRule::All)].into(),
            ..RealtimeChanges::default()
        }),
        ..ChangeStream::default()
    };
    let tail_of = |holder: &str| Tail {
        stream: stream.clone(),
        tenant: h.tenant,
        engine: opngw_control::changes::Engine::Sqlite,
        holder: holder.into(),
    };
    let (a, b) = (tail_of("a"), tail_of("b"));
    let hub = Hub::default();
    let mut feed = MemoryFeed::default();
    feed.push(1, 1);
    feed.push(2, 2);
    let mut memory = Memory::default();
    let store: &SqliteStore = &h.store;
    let run = async |tail: &Tail, memory: &mut Memory, feed: &mut MemoryFeed| {
        tail::pass(
            store,
            &hub,
            (tail, memory),
            feed,
            (&spec, Checker::Sqlite, Limits::default()),
        )
        .await
        .unwrap()
    };
    let at = |seq: i64| Some(opngw_control::changes::sqlite::cursor(seq));
    // A new tail starts at the head: the events before it are not delivered.
    assert_eq!(
        run(&a, &mut memory, &mut feed).await,
        Outcome::Ran {
            status: "active",
            cursor: at(2),
            sent: 0
        }
    );
    let stored = h.store.realtime_tails(app_id, "production").await.unwrap();
    assert_eq!(
        (stored[0].status.as_str(), stored[0].cursor.clone()),
        ("active", at(2))
    );
    // Another control plane cannot take it while the lease lasts.
    assert_eq!(
        run(&b, &mut Memory::default(), &mut feed).await,
        Outcome::Elsewhere
    );

    let mut s = hub.subscribe(
        stream.clone(),
        user("u1"),
        vec![Binding::new(1, ("*", "main", Some("posts")), None).unwrap()],
        None,
    );
    feed.push(3, 3);
    feed.push(4, 4);
    assert_eq!(
        run(&a, &mut memory, &mut feed).await,
        Outcome::Ran {
            status: "active",
            cursor: at(4),
            sent: 2
        }
    );
    let ids: Vec<Value> = drain(&mut s)
        .0
        .iter()
        .map(|d| d["record"]["id"].clone())
        .collect();
    assert_eq!(ids, [json!(3), json!(4)]);

    // The holder goes away; the next one resumes after the stored cursor.
    h.store
        .release_realtime_tail((app_id, "production", "db"), "a")
        .await
        .unwrap();
    feed.push(5, 5);
    assert_eq!(
        run(&b, &mut Memory::default(), &mut feed).await,
        Outcome::Ran {
            status: "active",
            cursor: at(5),
            sent: 1
        }
    );
    assert_eq!(drain(&mut s).0[0]["record"]["id"], 5);
    assert_eq!(run(&a, &mut memory, &mut feed).await, Outcome::Elsewhere);

    // The log was trimmed past the cursor: reset, refetch, live from the head.
    feed.events.clear();
    feed.push(8, 8);
    let outcome = run(&b, &mut Memory::default(), &mut feed).await;
    assert_eq!(
        outcome,
        Outcome::Ran {
            status: "reset",
            cursor: at(8),
            sent: 0
        }
    );
    let (got, notices) = drain(&mut s);
    assert!(got.is_empty(), "nothing delivered");
    assert_eq!(notices, ["refetch"]);
    // An invalidated slot: the same.
    feed.prepared = Some(opngw_control::changes::postgres::Slot::Reset);
    feed.push(9, 9);
    let outcome = run(&b, &mut Memory::default(), &mut feed).await;
    assert_eq!(
        outcome,
        Outcome::Ran {
            status: "reset",
            cursor: at(9),
            sent: 0
        }
    );
    assert_eq!(drain(&mut s).1, ["refetch"]);
    feed.push(10, 10);
    assert_eq!(
        run(&b, &mut Memory::default(), &mut feed).await,
        Outcome::Ran {
            status: "active",
            cursor: at(10),
            sent: 1
        }
    );

    // Realtime off: the tail is forgotten.
    h.store
        .forget_realtime_tails(app_id, "production", &[])
        .await
        .unwrap();
    assert!(
        h.store
            .realtime_tails(app_id, "production")
            .await
            .unwrap()
            .is_empty(),
        "forgotten"
    );
}
