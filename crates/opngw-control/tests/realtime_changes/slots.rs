//! The logical replication slots of PostgreSQL change streams end to end, against a real
//! PostgreSQL server with `wal_level=logical` (`OPNGW_TEST_POSTGRES_URL`, the opngw-slot
//! containers): the stream's own slot that ADR-0128's webhook pump reads, and the realtime tail's
//! (ADR-0170 §5), each created, peeked, advanced, resumed after a restart and dropped by the
//! production code ([`opngw_control::changes::postgres`], [`tail::pass`]) under a test-unique
//! name `opngw_test_<uuid>` (production names are fixed per instance; tests share the server).
//!
//! Skipped without a server, like the other PostgreSQL tests; skipped with a message when the
//! server's `wal_level` is not `logical`, except under the nightly gate (`OPNGW_GATE_FULL=1`),
//! where that fails.
//!
//! The runner is a double that runs a `Query` statement as opngw-agent's `pgquery` does: it logs
//! in as the query's user (the stream's `<database>_changes` role, `LOGIN REPLICATION`, created
//! by the instance's own start script [`postgres_start_sql`]) into the query's database,
//! `statement_timeout`, `BEGIN READ ONLY` (or `BEGIN`), the statement, at most `max_rows` rows as
//! text, `ROLLBACK` (or `COMMIT`). It holds no connection between queries.

use std::time::Duration;

use async_trait::async_trait;
use opngw_control::changes::postgres::{self, Slot, Target};
use opngw_control::realtime_changes::tail::{self, Feed, Memory, Outcome, Tail};
use opngw_control::realtime_changes::{Binding, Checker, Claims, Hub, Limits, QueryRunner};
use opngw_control::store::ChangeStore as _;
use opngw_core::manifest::{
    ChangeStream, Grants, RealtimeChanges, RealtimeRule, postgres_changes_role, postgres_names,
    postgres_start_sql,
};
use opngw_proto::runner::{Query, QueryAnswer, QueryRow, QueryValue};
use sqlx::{Connection as _, Executor as _, Row as _};

use super::*;

/// The server of `OPNGW_TEST_POSTGRES_URL` when it decodes logically; none (the test is skipped)
/// without one, or when its `wal_level` is not `logical` outside the nightly gate.
async fn logical_server() -> Option<String> {
    let admin = std::env::var("OPNGW_TEST_POSTGRES_URL").ok()?;
    let mut conn = sqlx::PgConnection::connect(&admin).await.unwrap();
    let level: String = sqlx::query_scalar("SHOW wal_level")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let _ = conn.close().await;
    if level == "logical" {
        return Some(admin);
    }
    let message = format!(
        "skipped: wal_level is {level}, logical replication needs wal_level=logical \
         (opngw-slot containers)"
    );
    assert!(
        std::env::var("OPNGW_GATE_FULL").as_deref() != Ok("1"),
        "{message}; OPNGW_GATE_FULL=1 requires it"
    );
    eprintln!("{message}");
    None
}

/// The runner double (see the module's documentation).
struct SlotRunner {
    admin: Url,
    password: String,
}

#[async_trait]
impl QueryRunner for SlotRunner {
    async fn query(&self, _: Uuid, query: Query, wait: Duration) -> Result<QueryAnswer, String> {
        tokio::time::timeout(wait, self.run(&query))
            .await
            .map_err(|_| "the runner did not answer in time".to_owned())?
    }

    async fn checks_claims(&self, _: Uuid) -> bool {
        true
    }
}

impl SlotRunner {
    async fn run(&self, query: &Query) -> Result<QueryAnswer, String> {
        assert!(query.steps.is_empty(), "change streams send one statement");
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
        // The simple protocol answers in text, as the agent forwards every value.
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(query.sql.clone()))
            .fetch_all(&mut conn)
            .await;
        let mut answer = QueryAnswer::default();
        match result {
            Ok(rows) => {
                answer.rows = rows
                    .iter()
                    .take(query.max_rows as usize)
                    .map(|row| QueryRow {
                        values: (0..row.len())
                            .map(|c| {
                                let text: Option<String> = row.try_get_unchecked(c).unwrap();
                                QueryValue {
                                    null: text.is_none(),
                                    text: text.unwrap_or_default(),
                                }
                            })
                            .collect(),
                    })
                    .collect();
                conn.execute(if query.write { "COMMIT" } else { "ROLLBACK" })
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Err(error) => {
                answer.sqlstate = error
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .map_or_else(|| "XX000".into(), std::borrow::Cow::into_owned);
                answer.message = error.to_string();
                let _ = conn.execute("ROLLBACK").await;
            }
        }
        let _ = conn.close().await;
        Ok(answer)
    }
}

/// Drops the test's slots, database and roles when it ends, also when it panics: on a thread of
/// its own (a panicking test's runtime cannot be blocked on).
struct Cleanup {
    admin: String,
    database: String,
    roles: Vec<String>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let (admin, database, roles) = (
            self.admin.clone(),
            self.database.clone(),
            self.roles.clone(),
        );
        let done = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut server = sqlx::PgConnection::connect(&admin).await?;
                // A database with a logical slot cannot be dropped; its slots go first.
                sqlx::query(
                    "SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots \
                     WHERE database = $1 AND active_pid IS NOT NULL",
                )
                .bind(&database)
                .execute(&mut server)
                .await?;
                sqlx::query(
                    "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots \
                     WHERE database = $1",
                )
                .bind(&database)
                .execute(&mut server)
                .await?;
                server
                    .execute(sqlx::AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS {database} WITH (FORCE)"
                    )))
                    .await?;
                for role in &roles {
                    server
                        .execute(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}")))
                        .await?;
                }
                server.close().await
            })
        })
        .join();
        assert!(
            matches!(done, Ok(Ok(()))) || std::thread::panicking(),
            "cleanup of {} failed: {done:?}",
            self.database
        );
    }
}

/// A throwaway instance: database `opngw_test_<uuid>` with the roles an instance has and its
/// start script run (which creates the stream's role), tables `items` (captured) and `audit`
/// (not), the runner double and a writer as the superuser.
struct Instance {
    admin: String,
    name: String,
    password: String,
    writer: sqlx::PgPool,
    target: Target,
    // Last: dropped after the writer's connections are closed.
    _cleanup: Cleanup,
}

/// The application's connections to `database`, as the superuser. They commit synchronously, as
/// instances do by default: the opngw-slot containers run `synchronous_commit=off`, and logical
/// decoding reads only flushed WAL, so their commits would reach the slot a moment later.
async fn writer(admin: &str, database: &str) -> sqlx::PgPool {
    let mut url = Url::parse(admin).unwrap();
    url.set_path(database);
    let options: sqlx::postgres::PgConnectOptions = url.as_str().parse().unwrap();
    sqlx::PgPool::connect_with(options.options([("synchronous_commit", "on")]))
        .await
        .unwrap()
}

/// A test-unique slot name; [`Target::slot`] is `'static` like the production names.
fn slot_name() -> &'static str {
    Box::leak(format!("opngw_test_{}", Uuid::now_v7().simple()).into_boxed_str())
}

impl Instance {
    async fn new(admin: String) -> Self {
        let name = format!("opngw_test_{}", Uuid::now_v7().simple());
        let (_, owner, app) = postgres_names(&name);
        let changes = postgres_changes_role(&name);
        let cleanup = Cleanup {
            admin: admin.clone(),
            database: name.clone(),
            roles: vec![changes.clone(), app.clone(), owner.clone()],
        };
        let mut server = sqlx::PgConnection::connect(&admin).await.unwrap();
        for sql in [
            format!("CREATE ROLE {owner} NOLOGIN"),
            format!("CREATE ROLE {app} NOLOGIN"),
            format!("CREATE DATABASE {name}"),
        ] {
            server.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
        }
        let _ = server.close().await;
        let writer = writer(&admin, &name).await;
        // The image trusts the container's loopback; this server wants a password.
        let password = Uuid::new_v4().simple().to_string();
        writer
            .execute(sqlx::AssertSqlSafe(postgres_start_sql(&name, false)))
            .await
            .unwrap();
        writer
            .execute(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {changes} PASSWORD '{password}'; \
                 CREATE TABLE items (id bigint PRIMARY KEY, name text, qty integer, \
                   done boolean, meta jsonb, price numeric); \
                 CREATE TABLE audit (id bigint PRIMARY KEY)"
            )))
            .await
            .unwrap();
        let target = Target {
            node: Uuid::nil(),
            instance: opngw_control::postgres::Instance {
                workload_id: "w".into(),
                source: opngw_control::postgres::Source::Application {
                    id: Uuid::nil(),
                    name: "db".into(),
                    environment: "production".into(),
                },
                resource: "db".into(),
                version: "17".into(),
                grants: Grants::Default,
                database: name.clone(),
                role_base: name.clone(),
            },
            role: changes,
            slot: slot_name(),
        };
        Self {
            admin,
            name,
            password,
            writer,
            target,
            _cleanup: cleanup,
        }
    }

    fn runner(&self) -> SlotRunner {
        SlotRunner {
            admin: Url::parse(&self.admin).unwrap(),
            password: self.password.clone(),
        }
    }

    async fn write(&self, sql: &str) {
        self.writer
            .execute(sqlx::AssertSqlSafe(sql.to_owned()))
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// The slot's plugin, database and status, if it exists.
    async fn slot(&self, slot: &str) -> Option<(String, String, String)> {
        let mut server = sqlx::PgConnection::connect(&self.admin).await.unwrap();
        let found = sqlx::query(
            "SELECT plugin::text, database::text, coalesce(wal_status, '') \
             FROM pg_replication_slots WHERE slot_name = $1",
        )
        .bind(slot)
        .fetch_optional(&mut server)
        .await
        .unwrap()
        .map(|r| (r.get(0), r.get(1), r.get(2)));
        let _ = server.close().await;
        found
    }

    /// A restart: every connection to the database goes (the writer's pool closed, the server
    /// ends the rest), then a new writer.
    async fn restart(&mut self) {
        self.writer.close().await;
        let mut server = sqlx::PgConnection::connect(&self.admin).await.unwrap();
        sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&self.name)
        .execute(&mut server)
        .await
        .unwrap();
        let _ = server.close().await;
        self.writer = writer(&self.admin, &self.name).await;
    }
}

/// The rows of the first batch: inserts, an update, a delete, a savepoint rolled back (row 4
/// never committed) and one released (row 5), a table the stream does not capture.
const FIRST: [&str; 4] = [
    "BEGIN; INSERT INTO items VALUES (1, 'a', 2, true, '{\"k\": [1, 2]}', 1.50); \
     INSERT INTO items VALUES (2, 'it''s', NULL, false, NULL, 7); \
     INSERT INTO audit VALUES (1); COMMIT",
    "UPDATE items SET name = 'a2', qty = 3 WHERE id = 1",
    "DELETE FROM items WHERE id = 2",
    "BEGIN; INSERT INTO items (id, name) VALUES (3, 'c'); SAVEPOINT s1; \
     INSERT INTO items (id, name) VALUES (4, 'rolled back'); ROLLBACK TO SAVEPOINT s1; \
     SAVEPOINT s2; INSERT INTO items (id, name) VALUES (5, 'released'); \
     RELEASE SAVEPOINT s2; COMMIT",
];

/// What the first batch decodes to: type, primary key, record and old record of each event.
fn first_events() -> Vec<Value> {
    let item = |id: &str, name: &str| json!({ "id": id, "name": name, "qty": null, "done": null, "meta": null, "price": null });
    vec![
        json!(["INSERT", { "id": "1" },
            { "id": "1", "name": "a", "qty": 2, "done": true, "meta": { "k": [1, 2] },
              "price": "1.50" }, null]),
        json!(["INSERT", { "id": "2" },
            { "id": "2", "name": "it's", "qty": null, "done": false, "meta": null,
              "price": "7" }, null]),
        json!(["UPDATE", { "id": "1" },
            { "id": "1", "name": "a2", "qty": 3, "done": true, "meta": { "k": [1, 2] },
              "price": "1.50" }, { "id": "1" }]),
        json!(["DELETE", { "id": "2" }, null, { "id": "2" }]),
        json!(["INSERT", { "id": "3" }, item("3", "c"), null]),
        json!(["INSERT", { "id": "5" }, item("5", "released"), null]),
    ]
}

/// The parts of events a test compares (cursors and times differ per run).
fn shape(events: &[Value]) -> Vec<Value> {
    for e in events {
        assert_eq!(
            (&e["engine"], &e["database"], &e["schema"], &e["table"]),
            (
                &json!("postgres"),
                &json!("db"),
                &json!("public"),
                &json!("items")
            ),
            "{e}"
        );
        assert_eq!(
            e["id"],
            format!("db:{}", e["cursor"].as_str().unwrap()),
            "{e}"
        );
    }
    events
        .iter()
        .map(|e| json!([e["type"], e["primary_key"], e["record"], e["old_record"]]))
        .collect()
}

fn ids(events: &[Value]) -> Vec<(String, String)> {
    events
        .iter()
        .map(|e| {
            (
                e["type"].as_str().unwrap().to_owned(),
                e["primary_key"]["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn cursors(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .map(|e| e["cursor"].as_str().unwrap().to_owned())
        .collect()
}

fn ascending(events: &[Value]) {
    let c = cursors(events);
    assert!(c.windows(2).all(|w| w[0] < w[1]), "{c:?}");
}

fn spec() -> ChangeStream {
    ChangeStream {
        tables: vec!["public.items".into()],
        realtime: Some(RealtimeChanges {
            rules: [("items".to_owned(), RealtimeRule::All)].into(),
            ..RealtimeChanges::default()
        }),
        ..ChangeStream::default()
    }
}

async fn read(
    runner: &SlotRunner,
    target: &Target,
    after: Option<&str>,
    limit: usize,
) -> opngw_control::changes::Batch {
    let spec = spec();
    let captures = |table: &str| spec.captures(table);
    postgres::read(runner, target, ("db", after, limit), &captures)
        .await
        .unwrap()
}

/// ADR-0128 §4: the stream's slot as the webhook pump uses it. Created once (then ready),
/// peeked without consuming: the events in order and typed, a rolled-back savepoint absent,
/// tables the stream does not capture skipped; read in pages after a cursor; advanced past whole
/// transactions before the cursor; resumed after every connection went without loss or
/// duplicates; dropped when the stream is turned off.
#[tokio::test]
async fn the_change_streams_slot_end_to_end() {
    let Some(admin) = logical_server().await else {
        return;
    };
    let mut db = Instance::new(admin).await;
    let target = db.target.clone();
    let runner = db.runner();

    assert_eq!(postgres::prepare(&runner, &target).await, Ok(Slot::Created));
    assert_eq!(postgres::prepare(&runner, &target).await, Ok(Slot::Ready));
    let (plugin, database, _) = db.slot(target.slot).await.expect("the slot exists");
    assert_eq!(
        (plugin.as_str(), database.as_str()),
        ("test_decoding", db.name.as_str())
    );

    for sql in FIRST {
        db.write(sql).await;
    }
    let batch = read(&runner, &target, None, 100).await;
    assert_eq!(shape(&batch.events), first_events());
    ascending(&batch.events);
    // The uncaptured table counts as pending; the last change read is the newest.
    assert_eq!(batch.pending, 7);
    assert!(batch.oldest_ms.is_some());
    assert_eq!(batch.last, batch.newest);
    let last = batch.last.clone().unwrap();
    assert_eq!(cursors(&batch.events).last(), Some(&last));
    // A peek consumes nothing.
    assert_eq!(read(&runner, &target, None, 100).await.events, batch.events);
    // Pages after a cursor.
    let page = read(&runner, &target, None, 2).await;
    assert_eq!(page.events, batch.events[..2]);
    let rest = read(&runner, &target, page.last.as_deref(), 100).await;
    assert_eq!(rest.events, batch.events[2..]);

    // Advanced through the cursor: only the cursor's own transaction is kept.
    postgres::trim(&runner, &target, Some(&last), 0)
        .await
        .unwrap();
    let kept = read(&runner, &target, None, 100).await;
    assert_eq!(kept.events, batch.events[4..], "only rows 3 and 5 are left");
    let after = read(&runner, &target, Some(&last), 100).await;
    assert_eq!(
        after.events,
        Vec::<Value>::new(),
        "nothing after the cursor"
    );
    db.write("INSERT INTO items (id, name) VALUES (6, 'f')")
        .await;
    db.write("UPDATE items SET qty = 9 WHERE id = 3").await;
    let more = read(&runner, &target, Some(&last), 100).await;
    assert_eq!(
        ids(&more.events),
        [("INSERT".into(), "6".into()), ("UPDATE".into(), "3".into())]
    );
    ascending(&more.events);
    assert!(more.events[0]["cursor"].as_str().unwrap() > last.as_str());
    let stored = more.last.clone().unwrap();
    postgres::trim(&runner, &target, Some(&stored), 0)
        .await
        .unwrap();

    // A restart: written before it, not read yet; every connection goes, a new runner.
    db.write("INSERT INTO items (id, name) VALUES (7, 'g')")
        .await;
    drop(runner);
    db.restart().await;
    let runner = db.runner();
    assert_eq!(postgres::prepare(&runner, &target).await, Ok(Slot::Ready));
    db.write("INSERT INTO items (id, name) VALUES (8, 'h')")
        .await;
    let resumed = read(&runner, &target, Some(&stored), 100).await;
    assert_eq!(
        ids(&resumed.events),
        [("INSERT".into(), "7".into()), ("INSERT".into(), "8".into())]
    );
    ascending(&resumed.events);

    // The stream is turned off: the slot goes (twice is fine).
    postgres::stop(&runner, &target).await.unwrap();
    assert_eq!(db.slot(target.slot).await, None);
    postgres::stop(&runner, &target).await.unwrap();
}

/// A tail's feed on the realtime slot, as the control plane's (`SourceFeed`): the same
/// production calls, and the events each read gave.
struct SlotFeed<'a> {
    runner: &'a SlotRunner,
    target: &'a Target,
    reads: std::sync::Mutex<Vec<Value>>,
}

impl SlotFeed<'_> {
    fn take(&self) -> Vec<Value> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
}

#[async_trait]
impl Feed for SlotFeed<'_> {
    async fn prepare(&mut self) -> Result<Slot, String> {
        postgres::prepare(self.runner, self.target).await
    }

    async fn read(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<opngw_control::changes::Batch, String> {
        let spec = spec();
        let captures = |table: &str| spec.captures(table);
        let batch =
            postgres::read(self.runner, self.target, ("db", after, limit), &captures).await?;
        self.reads.lock().unwrap().extend(batch.events.clone());
        Ok(batch)
    }

    async fn advance(&self, cursor: &str) -> Result<(), String> {
        postgres::trim(self.runner, self.target, Some(cursor), 0).await
    }
}

/// ADR-0170 §5: the realtime tail's slot next to the stream's own. The tail creates it and starts
/// at the head; reads after its cursor in order and typed, a rolled-back savepoint absent;
/// advances it, which leaves the stream's slot alone; resumes from the cursor in
/// `database_realtime_tails` under another holder after every connection went, without loss or
/// duplicates; realtime off drops it and only it.
#[tokio::test]
async fn the_realtime_tails_slot_end_to_end() {
    let Some(admin) = logical_server().await else {
        return;
    };
    let mut db = Instance::new(admin).await;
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
    let stream = (app_id, "production".to_owned(), "db".to_owned());

    // The stream's slot and the realtime tail's, both under test names.
    let own = db.target.clone();
    let realtime = Target {
        slot: slot_name(),
        ..own.realtime()
    };
    assert_eq!(
        (realtime.role.as_str(), realtime.instance.database.as_str()),
        (own.role.as_str(), own.instance.database.as_str())
    );
    let runner = db.runner();
    assert_eq!(postgres::prepare(&runner, &own).await, Ok(Slot::Created));

    let spec = spec();
    let hub = Hub::default();
    let _subscriber = hub.subscribe(
        stream.clone(),
        Claims::new(
            json!({ "sub": "u1", "role": "authenticated" })
                .as_object()
                .unwrap(),
        ),
        vec![Binding::new(1, ("*", "public", Some("items")), None).unwrap()],
        None,
    );
    let tail_of = |holder: &str| Tail {
        stream: stream.clone(),
        tenant: h.tenant,
        engine: opngw_control::changes::Engine::Postgres,
        holder: holder.into(),
    };
    let store: &SqliteStore = &h.store;
    let pass = async |tail: &Tail, memory: &mut Memory, feed: &mut SlotFeed<'_>| {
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
    let ran = |outcome: Outcome| match outcome {
        Outcome::Ran { status, cursor, .. } => {
            assert_eq!(status, "active");
            cursor
        }
        Outcome::Elsewhere => panic!("the tail is held elsewhere"),
    };

    let a = tail_of("a");
    let mut memory = Memory::default();
    let mut feed = SlotFeed {
        runner: &runner,
        target: &realtime,
        reads: std::sync::Mutex::default(),
    };
    // The tail creates its slot; a new tail starts at the head.
    assert_eq!(ran(pass(&a, &mut memory, &mut feed).await), None);
    let (plugin, database, _) = db.slot(realtime.slot).await.expect("the tail's slot");
    assert_eq!(
        (plugin.as_str(), database.as_str()),
        ("test_decoding", db.name.as_str())
    );
    db.write("INSERT INTO items (id, name) VALUES (100, 'before')")
        .await;
    let head = ran(pass(&a, &mut memory, &mut feed).await).expect("at the head");
    assert_eq!(
        feed.take(),
        Vec::<Value>::new(),
        "nothing before the head is delivered"
    );

    for sql in FIRST {
        db.write(sql).await;
    }
    let through = ran(pass(&a, &mut memory, &mut feed).await).unwrap();
    let got = feed.take();
    assert_eq!(shape(&got), first_events());
    ascending(&got);
    assert!(got[0]["cursor"].as_str().unwrap() > head.as_str());
    assert_eq!(cursors(&got).last(), Some(&through));
    let stored = h.store.realtime_tails(app_id, "production").await.unwrap();
    assert_eq!(stored[0].cursor.as_deref(), Some(through.as_str()));

    // The pass advanced the tail's slot: only the cursor's transaction is left in it. The
    // stream's slot still has everything.
    assert_eq!(
        read(&runner, &realtime, None, 100).await.events,
        got[4..],
        "only rows 3 and 5 are left"
    );
    let all = read(&runner, &own, None, 100).await;
    assert_eq!(shape(&all.events[1..]), first_events(), "the stream's slot");
    db.write("INSERT INTO items (id, name) VALUES (6, 'f')")
        .await;
    let next = ran(pass(&a, &mut memory, &mut feed).await).unwrap();
    assert_eq!(ids(&feed.take()), [("INSERT".into(), "6".into())]);

    // A restart: written before it, not read yet; the holder goes, every connection goes, a new
    // runner; the next holder resumes after the stored cursor.
    db.write("INSERT INTO items (id, name) VALUES (7, 'g')")
        .await;
    h.store
        .release_realtime_tail((app_id, "production", "db"), "a")
        .await
        .unwrap();
    drop(feed);
    drop(runner);
    db.restart().await;
    let runner = db.runner();
    let mut feed = SlotFeed {
        runner: &runner,
        target: &realtime,
        reads: std::sync::Mutex::default(),
    };
    db.write("INSERT INTO items (id, name) VALUES (8, 'h')")
        .await;
    let b = tail_of("b");
    let resumed = ran(pass(&b, &mut Memory::default(), &mut feed).await).unwrap();
    let got = feed.take();
    assert_eq!(
        ids(&got),
        [("INSERT".into(), "7".into()), ("INSERT".into(), "8".into())]
    );
    assert!(got[0]["cursor"].as_str().unwrap() > next.as_str());
    assert_eq!(cursors(&got).last(), Some(&resumed));
    assert_eq!(pass(&a, &mut memory, &mut feed).await, Outcome::Elsewhere);

    // Realtime off: the tail's slot goes, the stream's stays.
    postgres::stop(&runner, &realtime).await.unwrap();
    h.store
        .forget_realtime_tails(app_id, "production", &[])
        .await
        .unwrap();
    assert_eq!(db.slot(realtime.slot).await, None);
    assert!(db.slot(own.slot).await.is_some(), "the stream's slot stays");
    postgres::stop(&runner, &own).await.unwrap();
    assert_eq!(db.slot(own.slot).await, None);
}
