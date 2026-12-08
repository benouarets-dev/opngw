//! The WebSocket of realtime changes (ADR-0170 §1, §3, §4, §7, §8) with a real WebSocket client
//! against the realtime listener's router: Phoenix joins, replies and heartbeats in both
//! serializers, changes delivered end to end through the tail, the checks and the socket
//! (SQLite rules here, PostgreSQL row-level security with the runner double when
//! `OPNGW_TEST_POSTGRES_URL` is set), filters, refused joins, the limits, token refreshes,
//! expiry, revocation within the recheck (the hub's clock is the test's), anonymous
//! subscribers, replays with `after`, kicks, key rotation, directory access tokens, and the
//! frames `@supabase/realtime-js` sends.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicI64;

use futures_util::SinkExt as _;
use opngw_control::api::AppState;
use opngw_control::changes::{Batch, Engine, sqlite};
use opngw_control::realtime_changes::socket::{Target, replayed};
use opngw_control::realtime_changes::{Replayed, Replayer};
use opngw_control::store::RealmStore as _;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use super::*;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A SQLite resource with realtime rules (`posts`: everyone with a token, `notes`: the owner,
/// `tags`: a scope) and a sign-in resource.
fn sqlite_manifest(anon: bool) -> String {
    let digest = format!("@sha256:{}", "a".repeat(64));
    format!(
        "version: 1\nname: shop\nresources:\n  db:\n    kind: sqlite\n    changes:\n      tables: [posts, notes, tags]\n      realtime:\n        tables: [posts, notes, tags]\n        anon: {anon}\n        rules:\n          posts: all\n          notes: {{ owner: user_id }}\n          tags: {{ scope: \"tags:read\" }}\n  auth: {{ kind: oidc }}\ncomponents:\n  web:\n    kind: application\n    image: ghcr.io/acme/web{digest}\n    port: 3000\n    env:\n      OIDC_ISSUER: \"${{auth-issuer}}\"\n      OIDC_CLIENT_ID: \"${{auth-client-id}}\"\n    secrets:\n      OIDC_CLIENT_SECRET: auth-client-secret\n    routes:\n      - {{ host: shop.example, access: {{ public: true }} }}\n"
    )
}

/// What a client received.
#[derive(Debug, Clone, PartialEq)]
enum Got {
    Frame {
        join_ref: Option<String>,
        reference: Option<String>,
        topic: String,
        event: String,
        payload: Value,
    },
    Closed(Option<u16>),
}

impl Got {
    fn event(&self) -> &str {
        match self {
            Self::Frame { event, .. } => event,
            Self::Closed(_) => "closed",
        }
    }

    fn payload(&self) -> &Value {
        match self {
            Self::Frame { payload, .. } => payload,
            Self::Closed(_) => &Value::Null,
        }
    }

    /// `event` or `system:<code>`.
    fn tag(&self) -> String {
        match self {
            Self::Frame { event, payload, .. } if event == "system" => {
                format!("system:{}", payload["code"].as_str().unwrap_or_default())
            }
            Self::Frame { event, .. } => event.clone(),
            Self::Closed(code) => format!("closed:{}", code.unwrap_or_default()),
        }
    }
}

/// A WebSocket client speaking Phoenix as realtime-js does.
struct Client {
    ws: Ws,
    v2: bool,
    refs: u64,
}

impl Client {
    async fn connect(url: &str) -> Result<Self, u16> {
        match tokio_tungstenite::connect_async(url).await {
            Ok((ws, _)) => Ok(Self {
                ws,
                v2: url.contains("vsn=2.0.0"),
                refs: 0,
            }),
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                Err(response.status().as_u16())
            }
            Err(e) => panic!("{e}"),
        }
    }

    async fn raw(&mut self, text: &str) {
        self.ws.send(WsMessage::Text(text.into())).await.unwrap();
    }

    async fn push(&mut self, join_ref: Option<&str>, topic: &str, event: &str, payload: Value) {
        self.refs += 1;
        let reference = self.refs.to_string();
        let frame = if self.v2 {
            json!([join_ref, reference, topic, event, payload])
        } else {
            json!({ "join_ref": join_ref, "ref": reference, "topic": topic, "event": event,
                "payload": payload })
        };
        self.raw(&frame.to_string()).await;
    }

    fn parse(&self, text: &str) -> Got {
        let v: Value = serde_json::from_str(text).unwrap();
        let text = |v: &Value| v.as_str().map(str::to_owned);
        if self.v2 {
            assert!(v.is_array(), "vsn 2.0.0 frames are arrays: {v}");
            let a = v.as_array().unwrap();
            assert_eq!(a.len(), 5, "{v}");
            Got::Frame {
                join_ref: text(&a[0]),
                reference: text(&a[1]),
                topic: text(&a[2]).unwrap(),
                event: text(&a[3]).unwrap(),
                payload: a[4].clone(),
            }
        } else {
            assert!(v.is_object(), "vsn 1.0.0 frames are objects: {v}");
            Got::Frame {
                join_ref: text(&v["join_ref"]),
                reference: text(&v["ref"]),
                topic: text(&v["topic"]).unwrap(),
                event: text(&v["event"]).unwrap(),
                payload: v["payload"].clone(),
            }
        }
    }

    async fn next_within(&mut self, wait: Duration) -> Option<Got> {
        loop {
            let message = tokio::time::timeout(wait, tokio_stream::StreamExt::next(&mut self.ws))
                .await
                .ok()?;
            return Some(match message {
                None | Some(Err(_)) => Got::Closed(None),
                Some(Ok(WsMessage::Close(frame))) => Got::Closed(frame.map(|f| u16::from(f.code))),
                Some(Ok(WsMessage::Text(text))) => self.parse(text.as_str()),
                Some(Ok(_)) => continue,
            });
        }
    }

    async fn next(&mut self) -> Got {
        let Some(got) = self.next_within(Duration::from_secs(10)).await else {
            panic!("no frame in time");
        };
        got
    }

    /// What arrives until nothing does for a moment.
    async fn drain(&mut self) -> Vec<Got> {
        let mut out = Vec::new();
        while let Some(got) = self.next_within(Duration::from_millis(800)).await {
            let closed = matches!(got, Got::Closed(_));
            out.push(got);
            if closed {
                break;
            }
        }
        out
    }

    /// `phoenix heartbeat`; what arrived before its reply.
    async fn beat(&mut self) -> Vec<Got> {
        self.push(None, "phoenix", "heartbeat", json!({})).await;
        let mut before = Vec::new();
        loop {
            let got = self.next().await;
            if let Got::Frame { topic, event, .. } = &got
                && topic == "phoenix"
                && event == "phx_reply"
            {
                assert_eq!(got.payload()["status"], "ok");
                return before;
            }
            assert!(!matches!(got, Got::Closed(_)), "closed: {before:?} {got:?}");
            before.push(got);
        }
    }

    /// `phx_join`; the reply's payload, and after an `ok` with bindings, `system subscribed`.
    async fn join(&mut self, topic: &str, config: Value, token: Option<&str>) -> Value {
        let mut payload = json!({ "config": config });
        if let Some(token) = token {
            payload["access_token"] = json!(token);
        }
        let join_ref = (self.refs + 1).to_string();
        self.push(Some(&join_ref), topic, "phx_join", payload).await;
        let reply = self.next().await;
        assert_eq!(reply.event(), "phx_reply", "{reply:?}");
        let Got::Frame {
            join_ref: answered,
            topic: replied,
            ..
        } = &reply
        else {
            unreachable!()
        };
        assert_eq!(
            (answered.as_deref(), replied.as_str()),
            (Some(join_ref.as_str()), topic)
        );
        let payload = reply.payload().clone();
        let bound = payload["response"]["postgres_changes"]
            .as_array()
            .is_some_and(|b| !b.is_empty());
        if payload["status"] == "ok" && bound {
            let system = self.next().await;
            assert_eq!(system.tag(), "system:subscribed", "{system:?}");
            assert_eq!(system.payload()["status"], "ok");
        }
        payload
    }

    /// The `postgres_changes` that arrive until nothing does for a moment.
    async fn changes(&mut self) -> Vec<Value> {
        self.drain()
            .await
            .into_iter()
            .map(|g| {
                assert_eq!(g.event(), "postgres_changes", "{g:?}");
                g.payload().clone()
            })
            .collect()
    }
}

fn posts(table: &str) -> Value {
    json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": table }] })
}

/// A SQLite change of `table` with the row as read.
fn sqlite_change(seq: i64, table: &str, record: Value) -> Value {
    event(
        ("db", "sqlite", &sqlite::cursor(seq)),
        (ChangeType::Insert, "main", table),
        0,
        (row(json!({ "id": record["id"] })), row(record), None),
    )
}

/// An environment with a live deployment of `manifest`, the realtime listener on a port, and the
/// tail of its `db` driven by the test; the hub's clock is the test's.
struct Lab {
    h: Harness,
    clock: Arc<AtomicI64>,
    app: Uuid,
    node: Uuid,
    env: String,
    addr: std::net::SocketAddr,
    key: String,
    stream: StreamKey,
    spec: ChangeStream,
    feed: MemoryFeed,
    memory: Memory,
}

async fn deploy(h: &Harness, (app, node): (Uuid, Uuid), environment: &str, manifest: &str) {
    let now = clock::now();
    let d = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app,
        environment: environment.into(),
        manifest: manifest.into(),
        images: std::collections::BTreeMap::new(),
        releases: Vec::new(),
        services: Vec::new(),
        node_id: node,
        status: DeploymentStatus::Pending,
        message: None,
        created_by: None,
        commit_sha: None,
        created_at: now,
        updated_at: now,
    };
    h.store
        .create_app_deployment(&d, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    h.store
        .set_app_deployment_status(d.id, DeploymentStatus::Succeeded, None)
        .await
        .unwrap();
}

impl Lab {
    async fn new(manifest: &str) -> Self {
        let clock = Arc::new(AtomicI64::new(0));
        let read = Arc::clone(&clock);
        REALTIME_CLOCK.with(|c| {
            *c.borrow_mut() = Some(Arc::new(move || read.load(Ordering::SeqCst)));
        });
        let h = harness(true).await;
        let tenant = format!("/api/v1/tenants/{}", h.tenant);
        let (status, app) = call(
            &h.app,
            "POST",
            &format!("{tenant}/applications"),
            Some(&h.admin),
            Some(json!({ "manifest": manifest })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{app}");
        let app = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
        let (status, runner) = call(
            &h.app,
            "POST",
            "/api/v1/nodes",
            Some(&h.admin),
            Some(json!({ "name": "runner-1", "role": "runner" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{runner}");
        let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();
        deploy(&h, (app, node), "production", manifest).await;
        let env = format!("{tenant}/applications/{app}/environments/production");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = api::realtime_host_router(Arc::clone(&h.state));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let parsed = opngw_core::manifest::parse(manifest).unwrap();
        let (_, spec, _) = opngw_control::changes::streams_of(&parsed)
            .into_iter()
            .find(|(r, ..)| r == "db")
            .unwrap();
        let mut lab = Self {
            h,
            clock,
            app,
            node,
            env,
            addr,
            key: String::new(),
            stream: (app, "production".into(), "db".into()),
            spec,
            feed: MemoryFeed::default(),
            memory: Memory::default(),
        };
        lab.sync();
        let (status, settings) = lab.api("GET", "/realtime/changes", None).await;
        assert_eq!(status, StatusCode::OK, "{settings}");
        settings["public_key"]
            .as_str()
            .unwrap()
            .clone_into(&mut lab.key);
        lab
    }

    /// The hub's clock at the system's (tokens are issued by the system's).
    fn sync(&self) {
        self.clock
            .store(clock::now().unix_timestamp() * 1000, Ordering::SeqCst);
    }

    fn advance(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    async fn api(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(
            &self.h.app,
            method,
            &format!("{}{path}", self.env),
            Some(&self.h.admin),
            body,
        )
        .await
    }

    async fn token(&self, claims: Value, ttl: i64) -> String {
        let (status, issued) = self
            .api(
                "POST",
                "/realtime/changes/tokens",
                Some(json!({ "claims": claims, "ttl": ttl })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{issued}");
        assert_eq!(issued["public_key"], self.key.as_str());
        issued["token"].as_str().unwrap().to_owned()
    }

    fn url(&self, vsn: &str, key: &str) -> String {
        format!(
            "ws://{}/realtime/v1/websocket?apikey={key}&vsn={vsn}",
            self.addr
        )
    }

    async fn connect(&self, vsn: &str) -> Client {
        Client::connect(&self.url(vsn, &self.key)).await.unwrap()
    }

    /// One pass of the SQLite tail with its rules.
    async fn pass(&mut self) -> Outcome {
        let tail = Tail {
            stream: self.stream.clone(),
            tenant: self.h.tenant,
            engine: Engine::Sqlite,
            holder: "socket-test".into(),
        };
        let store: &SqliteStore = &self.h.store;
        tail::pass(
            store,
            &self.h.state.realtime.changes,
            (&tail, &mut self.memory),
            &mut self.feed,
            (&self.spec, Checker::Sqlite, Limits::default()),
        )
        .await
        .unwrap()
    }

    /// Starts the tail at a first event: what follows is live.
    async fn start(&mut self) {
        self.feed
            .events
            .push(sqlite_change(1, "posts", json!({ "id": 0 })));
        assert!(matches!(self.pass().await, Outcome::Ran { .. }));
    }
}

/// ADR-0170 §1: joins, replies, `system subscribed`, heartbeats and leaves in both serializers;
/// changes end to end through the tail, the rules and the socket, with binding ids and filters;
/// refused joins; anonymous subscribers only with `anon: true`; broadcast refused; counts and
/// the connections list (§7).
#[tokio::test]
async fn phoenix_channels_deliver_checked_changes_in_both_serializers() {
    let mut lab = Lab::new(&sqlite_manifest(false)).await;
    lab.start().await;
    let alice = lab
        .token(json!({ "sub": "alice", "role": "authenticated" }), 600)
        .await;
    let mut v1 = lab.connect("1.0.0").await;
    let mut v2 = lab.connect("2.0.0").await;

    for c in [&mut v1, &mut v2] {
        assert!(c.beat().await.is_empty(), "nothing before the reply");
        let reply = c.join("realtime:posts", posts("posts"), Some(&alice)).await;
        assert_eq!(reply["status"], "ok", "{reply}");
        // The bindings as sent, with their ids; no filter key when none was sent.
        assert_eq!(
            reply["response"]["postgres_changes"],
            json!([{ "event": "*", "schema": "public", "table": "posts", "id": 1 }])
        );
    }
    // A filtered binding and the owner rule on another channel of the second client.
    let reply = v2
        .join(
            "realtime:mine",
            json!({ "postgres_changes": [
                { "event": "INSERT", "schema": "public", "table": "notes" },
                { "event": "*", "schema": "public", "table": "posts", "filter": "id=eq.2" },
            ] }),
            None,
        )
        .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["response"]["postgres_changes"][1],
        json!({ "event": "*", "schema": "public", "table": "posts", "filter": "id=eq.2", "id": 2 })
    );

    lab.feed
        .events
        .push(sqlite_change(2, "posts", json!({ "id": 1, "title": "a" })));
    lab.feed
        .events
        .push(sqlite_change(3, "posts", json!({ "id": 2, "title": "b" })));
    lab.feed.events.push(sqlite_change(
        4,
        "notes",
        json!({ "id": 7, "user_id": "alice" }),
    ));
    lab.feed.events.push(sqlite_change(
        5,
        "notes",
        json!({ "id": 8, "user_id": "bob" }),
    ));
    assert!(matches!(lab.pass().await, Outcome::Ran { .. }));

    let got = v1.changes().await;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0]["ids"], json!([1]));
    let data = &got[0]["data"];
    assert_eq!(
        (&data["type"], &data["schema"], &data["table"]),
        (&json!("INSERT"), &json!("main"), &json!("posts"))
    );
    assert_eq!(data["record"], json!({ "id": 1, "title": "a" }));
    assert_eq!(data["errors"], Value::Null);
    assert_eq!(data["cursor"], sqlite::cursor(2).as_str());
    // The second client: posts on its first channel, the filtered post and its own note on the
    // second, never bob's note.
    let mut by_topic: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for g in v2.drain().await {
        let Got::Frame {
            topic,
            event,
            payload,
            ..
        } = g
        else {
            panic!("closed");
        };
        assert_eq!(event, "postgres_changes");
        by_topic
            .entry(topic)
            .or_default()
            .push(json!([payload["ids"], payload["data"]["record"]["id"]]));
    }
    assert_eq!(
        by_topic["realtime:posts"],
        [json!([[1], 1]), json!([[1], 2])]
    );
    assert_eq!(
        by_topic["realtime:mine"],
        [json!([[2], 2]), json!([[1], 7])],
        "the filter and the owner rule"
    );

    // Refused joins: the reason, the channel not joined.
    for (config, reason) in [
        (posts("audit"), "unknown_table"),
        (
            json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "posts",
                "filter": "id=like.2" }] }),
            "invalid_binding",
        ),
        (
            json!({ "postgres_changes": [{ "event": "TRUNCATE", "schema": "public", "table": "posts" }] }),
            "invalid_binding",
        ),
        (
            json!({ "postgres_changes": [{ "event": "*", "schema": "audit", "table": "posts" }] }),
            "unknown_schema",
        ),
        (
            json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "posts" }],
                "opngw": { "database": "other" } }),
            "unknown_database",
        ),
        (
            json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "posts" }],
                "opngw": { "after": "not-a-cursor" } }),
            "invalid_cursor",
        ),
    ] {
        let reply = v1.join("realtime:bad", config, None).await;
        assert_eq!(reply["status"], "error", "{reply}");
        let text = reply["response"]["reason"].as_str().unwrap();
        assert!(text.starts_with(reason), "{reason}: {text}");
    }
    let reply = v1.join("room", posts("posts"), None).await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("invalid_topic")
    );
    // Broadcast and presence are not spoken here.
    v1.push(
        Some("1"),
        "realtime:posts",
        "broadcast",
        json!({ "type": "broadcast" }),
    )
    .await;
    let reply = v1.next().await;
    assert_eq!(
        (reply.event(), &reply.payload()["status"]),
        ("phx_reply", &json!("error"))
    );

    // Without a token on a database without anon: refused; a bad token: refused.
    let mut anon = lab.connect("2.0.0").await;
    let reply = anon.join("realtime:posts", posts("posts"), None).await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("anon_not_allowed"),
        "{reply}"
    );
    // supabase-js sends its key as the token until someone signs in: still anon.
    let key = lab.key.clone();
    let reply = anon
        .join("realtime:posts", posts("posts"), Some(&key))
        .await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("anon_not_allowed")
    );
    let reply = anon
        .join(
            "realtime:posts",
            posts("posts"),
            Some("eyJhbGciOiJIUzI1NiJ9.e30.x"),
        )
        .await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("invalid_token")
    );
    // A channel without bindings needs no token (nothing flows on it).
    let reply = anon.join("realtime:presence", json!({}), None).await;
    assert_eq!(reply["response"]["postgres_changes"], json!([]));

    // The counts of the stream and the connections list.
    let (status, streams) = lab.api("GET", "/changes", None).await;
    assert_eq!(status, StatusCode::OK, "{streams}");
    let realtime = &streams["streams"][0]["realtime"];
    assert_eq!(
        (
            realtime["connections"].as_u64(),
            realtime["subscriptions"].as_u64()
        ),
        (Some(2), Some(3))
    );
    let (status, list) = lab
        .api("GET", "/realtime/changes/connections?limit=2", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["connections"].as_array().unwrap().len(), 2);
    assert_eq!(list["connections"][0]["subject"], "alice");
    let cursor = list["cursor"].as_str().unwrap().to_owned();
    let (_, rest) = lab
        .api(
            "GET",
            &format!("/realtime/changes/connections?limit=2&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(rest["connections"].as_array().unwrap().len(), 1);
    assert_eq!(rest["connections"][0]["subject"], Value::Null);
    assert_eq!(rest["cursor"], Value::Null);

    // Leaving a channel ends its subscription.
    v1.push(Some("2"), "realtime:posts", "phx_leave", json!({}))
        .await;
    assert_eq!(v1.next().await.payload()["status"], "ok");
    lab.feed
        .events
        .push(sqlite_change(6, "posts", json!({ "id": 3 })));
    lab.pass().await;
    assert!(v1.drain().await.is_empty(), "left");
    assert_eq!(v2.changes().await.len(), 1);

    // Unknown keys and versions are refused before the upgrade.
    assert_eq!(
        Client::connect(&lab.url("2.0.0", "rtpk_0000")).await.err(),
        Some(401)
    );
    assert_eq!(
        Client::connect(&lab.url("3.0.0", &lab.key)).await.err(),
        Some(400)
    );
}

/// ADR-0170 §1, §2: a refresh with the same identity replaces the claims (the next change is
/// checked with them), another identity closes the channels, a bad token closes them; `exp`
/// stops delivery at once and closes after the grace; revoked changes tokens close within the
/// recheck (another control plane revoked them) and at once in this process.
#[tokio::test]
async fn tokens_refresh_expire_and_are_revoked() {
    let mut lab = Lab::new(&sqlite_manifest(false)).await;
    lab.start().await;
    let plain = lab
        .token(json!({ "sub": "u1", "role": "authenticated" }), 600)
        .await;
    let scoped = lab
        .token(
            json!({ "sub": "u1", "role": "authenticated", "scopes": ["tags:read"] }),
            600,
        )
        .await;
    let mut c = lab.connect("2.0.0").await;
    assert_eq!(
        c.join("realtime:tags", posts("tags"), Some(&plain)).await["status"],
        "ok"
    );
    lab.feed
        .events
        .push(sqlite_change(2, "tags", json!({ "id": 1 })));
    lab.pass().await;
    assert!(c.drain().await.is_empty(), "no scope, no row");
    c.push(
        Some("1"),
        "realtime:tags",
        "access_token",
        json!({ "access_token": scoped }),
    )
    .await;
    assert!(
        c.beat().await.is_empty(),
        "the same identity keeps its channels"
    );
    lab.feed
        .events
        .push(sqlite_change(3, "tags", json!({ "id": 2 })));
    lab.pass().await;
    let got = c.changes().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["data"]["record"]["id"], 2);
    // Another identity: the channels end.
    let other = lab
        .token(json!({ "sub": "u2", "role": "authenticated" }), 600)
        .await;
    c.push(
        Some("1"),
        "realtime:tags",
        "access_token",
        json!({ "access_token": other }),
    )
    .await;
    let tags: Vec<String> = c.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:identity_changed", "phx_close"]);
    // A bad token ends the channels of the new identity too.
    assert_eq!(
        c.join("realtime:posts", posts("posts"), Some(&other)).await["status"],
        "ok"
    );
    c.push(
        Some("1"),
        "realtime:posts",
        "access_token",
        json!({ "access_token": "x.y.z" }),
    )
    .await;
    let tags: Vec<String> = c.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:invalid_token", "phx_close"]);

    // Expiry: nothing after exp, closed after the grace.
    lab.sync();
    let short = lab
        .token(json!({ "sub": "u3", "role": "authenticated" }), 10)
        .await;
    let mut e = lab.connect("1.0.0").await;
    assert_eq!(
        e.join("realtime:posts", posts("posts"), Some(&short)).await["status"],
        "ok"
    );
    lab.advance(12_000);
    let tags: Vec<String> = e.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:token_expired"]);
    lab.feed
        .events
        .push(sqlite_change(4, "posts", json!({ "id": 4 })));
    lab.pass().await;
    assert!(e.beat().await.is_empty(), "no change after exp");
    lab.advance(30_000);
    let tags: Vec<String> = e.drain().await.iter().map(Got::tag).collect();
    assert_eq!(
        tags,
        ["system:token_expired", "phx_close"],
        "closed after the grace"
    );

    // Revoked on another control plane (only the store knows): closed within the recheck.
    let fresh = lab
        .token(json!({ "sub": "u4", "role": "authenticated" }), 600)
        .await;
    let mut r = lab.connect("2.0.0").await;
    assert_eq!(
        r.join("realtime:posts", posts("posts"), Some(&fresh)).await["status"],
        "ok"
    );
    lab.h
        .store
        .revoke_realtime_change_tokens(lab.app, "production")
        .await
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        seen.extend(r.beat().await);
        lab.advance(31_000);
    }
    seen.extend(r.drain().await);
    let tags: Vec<String> = seen.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:token_revoked", "phx_close"]);
    // The revoked token no longer joins.
    let reply = r.join("realtime:posts", posts("posts"), Some(&fresh)).await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .contains("revoked")
    );

    // Revoked through the API in this process: at once.
    let fresh = lab
        .token(json!({ "sub": "u5", "role": "authenticated" }), 600)
        .await;
    let mut s = lab.connect("2.0.0").await;
    assert_eq!(
        s.join("realtime:posts", posts("posts"), Some(&fresh)).await["status"],
        "ok"
    );
    let (status, revoked) = lab
        .api("POST", "/realtime/changes/tokens/revoke", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["token_version"], 3);
    let tags: Vec<String> = s.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:token_revoked", "phx_close"]);
}

/// ADR-0170 §3: connections per environment and tenant, channels per connection, bindings per
/// channel, joins per second, the heartbeat and the join of a socket without a token.
#[tokio::test]
async fn the_limits_hold_at_their_boundaries() {
    let lab = Lab::new(&sqlite_manifest(true)).await;
    deploy(
        &lab.h,
        (lab.app, lab.node),
        "staging",
        &sqlite_manifest(true),
    )
    .await;
    let staging = format!(
        "/api/v1/tenants/{}/applications/{}/environments/staging/realtime/changes",
        lab.h.tenant, lab.app
    );
    let (status, settings) = call(&lab.h.app, "GET", &staging, Some(&lab.h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    let staging_key = settings["public_key"].as_str().unwrap().to_owned();
    assert_ne!(staging_key, lab.key);
    lab.h.state.realtime.sockets.set_limits(2, 3);
    let a = lab.connect("2.0.0").await;
    let mut b = lab.connect("2.0.0").await;
    assert_eq!(
        Client::connect(&lab.url("2.0.0", &lab.key)).await.err(),
        Some(429),
        "per environment"
    );
    let c = Client::connect(&lab.url("2.0.0", &staging_key))
        .await
        .unwrap();
    assert_eq!(
        Client::connect(&lab.url("2.0.0", &staging_key)).await.err(),
        Some(429),
        "per tenant"
    );
    drop((a, c));
    lab.h.state.realtime.sockets.set_limits(500, 2000);

    // 10 joins per second, 100 channels per connection.
    for n in 0..100 {
        if n % 10 == 0 {
            lab.advance(1_001);
            assert!(b.beat().await.is_empty(), "nothing before the reply");
        }
        let reply = b.join(&format!("realtime:c{n}"), json!({}), None).await;
        assert_eq!(reply["status"], "ok", "{n}: {reply}");
    }
    let reply = b.join("realtime:c100", json!({}), None).await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("rate_limited")
    );
    lab.advance(1_001);
    let reply = b.join("realtime:c100", json!({}), None).await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("too_many_channels"),
        "{reply}"
    );
    // A joined topic may be joined again (it replaces the channel).
    assert_eq!(
        b.join("realtime:c5", posts("posts"), None).await["status"],
        "ok"
    );
    // 20 bindings per channel.
    let mut d = lab.connect("1.0.0").await;
    let many: Vec<Value> = (0..21)
        .map(|_| json!({ "event": "*", "schema": "public", "table": "posts" }))
        .collect();
    let reply = d
        .join(
            "realtime:x",
            json!({ "postgres_changes": many[..20].to_vec() }),
            None,
        )
        .await;
    assert_eq!(reply["status"], "ok", "anon: true accepts no token");
    let reply = d
        .join("realtime:y", json!({ "postgres_changes": many }), None)
        .await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("too_many_bindings")
    );

    // 60 s without a heartbeat close the socket.
    lab.advance(60_001);
    let tags: Vec<String> = d.drain().await.iter().map(Got::tag).collect();
    assert_eq!(
        tags.last().map(String::as_str),
        Some("closed:4000"),
        "{tags:?}"
    );
    // A socket without a token that does not join within 10 s is closed.
    let mut idle = lab.connect("2.0.0").await;
    lab.advance(10_001);
    assert_eq!(
        idle.drain().await.last().map(Got::tag).as_deref(),
        Some("closed:4009")
    );
}

/// ADR-0170 §7: a kick closes the connection; a rotated key closes those with the old key and
/// refuses it from then on.
#[tokio::test]
async fn kicks_and_key_rotation_close_connections() {
    let lab = Lab::new(&sqlite_manifest(false)).await;
    let token = lab
        .token(json!({ "sub": "k", "role": "authenticated" }), 600)
        .await;
    let mut a = lab.connect("2.0.0").await;
    let mut b = lab.connect("1.0.0").await;
    for c in [&mut a, &mut b] {
        assert_eq!(
            c.join("realtime:posts", posts("posts"), Some(&token)).await["status"],
            "ok"
        );
    }
    let (_, list) = lab.api("GET", "/realtime/changes/connections", None).await;
    let id = list["connections"][0]["id"].as_str().unwrap().to_owned();
    let (status, _) = lab
        .api(
            "DELETE",
            &format!("/realtime/changes/connections/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let tags: Vec<String> = a.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:kicked", "phx_close", "closed:4001"]);
    // Gone once its socket ended.
    let mut status = StatusCode::NO_CONTENT;
    for _ in 0..50 {
        (status, _) = lab
            .api(
                "DELETE",
                &format!("/realtime/changes/connections/{id}"),
                None,
            )
            .await;
        if status == StatusCode::NOT_FOUND {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, StatusCode::NOT_FOUND, "gone");
    let audit = lab
        .h
        .store
        .audit_records(
            opngw_control::store::AuditScope::Org(lab.h.org),
            0,
            500,
            &opngw_control::store::AuditFilter::default(),
        )
        .await
        .unwrap();
    for action in [
        "application.realtime.connection.kick",
        "application.realtime.token.issue",
    ] {
        assert!(audit.iter().any(|r| r.action == action), "{action}");
    }

    let (status, rotated) = lab.api("POST", "/realtime/changes/key", None).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let new_key = rotated["public_key"].as_str().unwrap();
    assert_ne!(new_key, lab.key);
    assert!(rotated["rotated_at"].is_string());
    let tags: Vec<String> = b.drain().await.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:key_rotated", "phx_close", "closed:4003"]);
    assert_eq!(
        Client::connect(&lab.url("2.0.0", &lab.key)).await.err(),
        Some(401)
    );
    let mut c = Client::connect(&lab.url("2.0.0", new_key)).await.unwrap();
    assert_eq!(
        c.join("realtime:posts", posts("posts"), Some(&token)).await["status"],
        "ok"
    );
}

/// Replays from the test's events with the production decision of what is too old.
struct SqliteReplayer(Mutex<Vec<Value>>);

#[async_trait]
impl Replayer for SqliteReplayer {
    async fn read(&self, _: &AppState, _: Target<'_>, after: &str) -> Result<Replayed, String> {
        let all = self.0.lock().unwrap().clone();
        let cursor = |e: &Value| e["cursor"].as_str().unwrap().to_owned();
        let events: Vec<Value> = all
            .iter()
            .filter(|e| cursor(e).as_str() > after)
            .cloned()
            .collect();
        let batch = Batch {
            last: events.last().map(cursor),
            newest: all.last().map(cursor),
            oldest: all.first().map(cursor),
            pending: all.len() as u64,
            oldest_ms: None,
            events,
        };
        replayed(Engine::Sqlite, after, batch, || async { Ok(None) }).await
    }

    async fn fan_out(&self, _: &AppState, t: Target<'_>, hub: &Hub, events: &[Value]) -> FanOut {
        fan_out(
            hub,
            t.stream,
            t.spec,
            Checker::Sqlite,
            events,
            Limits::default(),
        )
        .await
    }

    async fn columns(
        &self,
        _: &AppState,
        _: Target<'_>,
        _: &str,
    ) -> Result<Option<Vec<String>>, String> {
        Err("not looked at".into())
    }
}

/// ADR-0170 §4: `config.opngw.after` replays what followed the cursor, checked like live
/// changes, then the channel is live without repeating what the replay sent; a cursor older
/// than the source is `refetch {reason: cursor_expired}`.
#[tokio::test]
async fn joins_with_after_replay_and_then_go_live() {
    let mut lab = Lab::new(&sqlite_manifest(false)).await;
    lab.start().await;
    for seq in 2..=4 {
        let owner = if seq == 3 { "bob" } else { "alice" };
        lab.feed.events.push(sqlite_change(
            seq,
            "notes",
            json!({ "id": seq, "user_id": owner }),
        ));
    }
    // The tail is through 3; 4 follows.
    let through_three: Vec<Value> = lab.feed.events[..3].to_vec();
    let all = std::mem::replace(&mut lab.feed.events, through_three);
    lab.pass().await;
    lab.feed.events = all.clone();
    lab.h
        .state
        .realtime
        .sockets
        .set_replayer(Arc::new(SqliteReplayer(Mutex::new(all))));
    let token = lab
        .token(json!({ "sub": "alice", "role": "authenticated" }), 600)
        .await;
    let mut c = lab.connect("2.0.0").await;
    let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "notes" }],
        "opngw": { "after": sqlite::cursor(1) } });
    assert_eq!(
        c.join("realtime:notes", config, Some(&token)).await["status"],
        "ok"
    );
    let replayed: Vec<Value> = c
        .changes()
        .await
        .iter()
        .map(|p| p["data"]["record"]["id"].clone())
        .collect();
    assert_eq!(replayed, [json!(2), json!(4)], "alice's notes, not bob's");
    // The tail reaches 4 (already replayed) and 5 (new).
    lab.feed.events.push(sqlite_change(
        5,
        "notes",
        json!({ "id": 5, "user_id": "alice" }),
    ));
    lab.pass().await;
    let live: Vec<Value> = c
        .changes()
        .await
        .iter()
        .map(|p| p["data"]["cursor"].clone())
        .collect();
    assert_eq!(live, [json!(sqlite::cursor(5))], "4 is not sent twice");

    // A cursor older than the source: refetch, then live.
    lab.h
        .state
        .realtime
        .sockets
        .set_replayer(Arc::new(SqliteReplayer(Mutex::new(
            lab.feed.events[2..].to_vec(),
        ))));
    let mut d = lab.connect("1.0.0").await;
    let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "notes" }],
        "opngw": { "after": sqlite::cursor(1) } });
    assert_eq!(
        d.join("realtime:notes", config, Some(&token)).await["status"],
        "ok"
    );
    let notice = d.next().await;
    assert_eq!(notice.tag(), "system:refetch");
    assert_eq!(notice.payload()["reason"], "cursor_expired");
    lab.feed.events.push(sqlite_change(
        6,
        "notes",
        json!({ "id": 6, "user_id": "alice" }),
    ));
    lab.pass().await;
    assert_eq!(d.changes().await.len(), 1);
}

/// The exact frames `@supabase/realtime-js` 2.x sends (recorded; vsn 1.0.0 objects and 2.0.0
/// arrays with `join_ref` first), and that its client accepts the answers: the reply echoes
/// every binding as sent with a numeric `id` (realtime-js unsubscribes on any mismatch),
/// `postgres_changes` carries `ids` and `data` with `type`, `record`, `columns`.
#[tokio::test]
async fn supabase_realtime_js_frames_are_understood() {
    let mut lab = Lab::new(&sqlite_manifest(false)).await;
    lab.start().await;
    let token = lab
        .token(json!({ "sub": "js", "role": "authenticated" }), 600)
        .await;
    let config = r#"{"broadcast":{"ack":false,"self":false},"presence":{"key":"","enabled":false},"postgres_changes":[{"event":"*","schema":"public","table":"posts"}],"private":false}"#;
    let frames = [
        (
            "1.0.0",
            format!(
                r#"{{"topic":"realtime:any","event":"phx_join","payload":{{"config":{config},"access_token":"{token}"}},"ref":"1","join_ref":"1"}}"#
            ),
            r#"{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"2"}"#.to_owned(),
            format!(
                r#"{{"topic":"realtime:any","event":"access_token","payload":{{"access_token":"{token}"}},"ref":"3","join_ref":"1"}}"#
            ),
            r#"{"topic":"realtime:any","event":"phx_leave","payload":{},"ref":"4","join_ref":"1"}"#
                .to_owned(),
        ),
        (
            "2.0.0",
            format!(
                r#"["1","1","realtime:any","phx_join",{{"config":{config},"access_token":"{token}"}}]"#
            ),
            r#"[null,"2","phoenix","heartbeat",{}]"#.to_owned(),
            format!(r#"["1","3","realtime:any","access_token",{{"access_token":"{token}"}}]"#),
            r#"["1","4","realtime:any","phx_leave",{}]"#.to_owned(),
        ),
    ];
    for (n, (vsn, join, heartbeat, refresh, leave)) in frames.into_iter().enumerate() {
        let mut c = lab.connect(vsn).await;
        c.raw(&join).await;
        let reply = c.next().await;
        let Got::Frame {
            join_ref,
            reference,
            topic,
            event,
            payload,
        } = &reply
        else {
            panic!("{reply:?}");
        };
        assert_eq!(
            (
                join_ref.as_deref(),
                reference.as_deref(),
                topic.as_str(),
                event.as_str()
            ),
            (Some("1"), Some("1"), "realtime:any", "phx_reply")
        );
        assert_eq!(payload["status"], "ok");
        let echoed = &payload["response"]["postgres_changes"][0];
        assert_eq!(
            (&echoed["event"], &echoed["schema"], &echoed["table"]),
            (&json!("*"), &json!("public"), &json!("posts"))
        );
        assert!(echoed["id"].is_u64() && echoed.get("filter").is_none());
        let system = c.next().await;
        assert_eq!(system.tag(), "system:subscribed");
        assert_eq!(system.payload()["extension"], "postgres_changes");
        assert_eq!(system.payload()["channel"], "any");
        c.raw(&heartbeat).await;
        let Got::Frame {
            reference,
            topic,
            payload,
            ..
        } = c.next().await
        else {
            panic!("closed");
        };
        assert_eq!(
            (reference.as_deref(), topic.as_str(), &payload),
            (
                Some("2"),
                "phoenix",
                &json!({ "status": "ok", "response": {} })
            )
        );
        c.raw(&refresh).await;
        let seq = 10 + i64::try_from(n).unwrap();
        lab.feed
            .events
            .push(sqlite_change(seq, "posts", json!({ "id": seq })));
        lab.pass().await;
        let Got::Frame {
            join_ref,
            event,
            payload,
            ..
        } = c.next().await
        else {
            panic!("closed");
        };
        assert_eq!(
            (join_ref.as_deref(), event.as_str()),
            (Some("1"), "postgres_changes")
        );
        assert_eq!(payload["ids"], json!([echoed["id"]]));
        let data = &payload["data"];
        assert_eq!(data["type"], "INSERT");
        assert_eq!(data["record"], json!({ "id": seq }));
        assert_eq!(data["columns"], json!([{ "name": "id", "type": null }]));
        assert!(data["commit_timestamp"].is_string());
        c.raw(&leave).await;
        let Got::Frame {
            reference,
            event,
            payload,
            ..
        } = c.next().await
        else {
            panic!("closed");
        };
        assert_eq!(
            (reference.as_deref(), event.as_str(), &payload["status"]),
            (Some("4"), "phx_reply", &json!("ok"))
        );
    }
}

/// ADR-0170 §1, §2: an access token of the environment's user directory (its `kind: oidc`
/// resource's client) is accepted with ADR-0129's claims; another client's is not; the
/// person's session ending or the person being disabled closes the channels within the
/// recheck.
#[tokio::test]
async fn directory_access_tokens_live_as_long_as_their_session() {
    use opngw_control::realm::Method;
    use opngw_control::realm::token::SigningKey;
    use opngw_control::store::RealmSession;

    let mut lab = Lab::new(&sqlite_manifest(false)).await;
    lab.start().await;
    let realms = format!("/api/v1/tenants/{}/realms", lab.h.tenant);
    let (status, realm) = call(
        &lab.h.app,
        "POST",
        &realms,
        Some(&lab.h.admin),
        Some(json!({ "name": "Customers", "domain": "localhost:4000" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{realm}");
    let realm_id = Uuid::parse_str(realm["id"].as_str().unwrap()).unwrap();
    let mut clients = Vec::new();
    for name in ["Shop", "Other"] {
        let (status, client) = call(
            &lab.h.app,
            "POST",
            &format!("{realms}/{realm_id}/clients"),
            Some(&lab.h.admin),
            Some(
                json!({ "name": name, "kind": "web", "redirect_uris": ["https://shop.example/cb"],
                "scopes": ["notes:read"] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{client}");
        clients.push(client["client"]["id"].as_str().unwrap().to_owned());
    }
    for (name, value) in [
        ("auth-directory-id", realm_id.to_string()),
        ("auth-client-id", clients[0].clone()),
    ] {
        lab.h
            .store
            .set_app_variable(
                lab.app,
                "production",
                name,
                &value,
                AuditEntry::new(None, "test", "t"),
            )
            .await
            .unwrap();
    }
    let realm = lab.h.store.realm(realm_id).await.unwrap().unwrap();
    let key = lab
        .h
        .store
        .realm_keys(realm_id)
        .await
        .unwrap()
        .into_iter()
        .find(|k| k.retired_at.is_none())
        .unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let pkcs8 = vault
        .open(&format!("realm-key:{}", key.public.kid), &key.sealed)
        .unwrap();
    let signer = SigningKey::from_pkcs8(key.public.kid.clone(), &pkcs8).unwrap();
    let person = |email: &str| opngw_control::realm::RealmUser {
        id: Uuid::now_v7(),
        realm_id,
        email: email.into(),
        email_verified: true,
        display_name: email.into(),
        has_password: false,
        passkeys: 0,
        totp: false,
        locked_until: None,
        disabled_at: None,
        last_sign_in_at: None,
        created_at: clock::now(),
    };
    let session = |user: Uuid| RealmSession {
        id: Uuid::now_v7(),
        token_hash: Uuid::new_v4().as_bytes().to_vec(),
        user_id: user,
        method: Method::Password,
        auth_time: clock::now(),
        created_at: clock::now(),
        last_seen_at: clock::now(),
        expires_at: clock::now() + time::Duration::days(1),
    };
    let token = |user: Uuid, sid: Uuid, client: &str| {
        let now = clock::now().unix_timestamp();
        signer
            .sign(
                "at+jwt",
                &json!({ "iss": realm.issuer, "sub": user, "aud": realm.audience,
                    "client_id": client, "scope": "openid notes:read", "sid": sid,
                    "iat": now, "exp": now + 300, "jti": Uuid::now_v7() }),
            )
            .unwrap()
    };
    let ada = person("ada@example.com");
    lab.h.store.create_realm_user(&ada, None).await.unwrap();
    let ada_session = session(ada.id);
    lab.h
        .store
        .create_realm_session(&ada_session, None, None)
        .await
        .unwrap();
    let ada_token = token(ada.id, ada_session.id, &clients[0]);

    lab.sync();
    let mut c = lab.connect("2.0.0").await;
    // Another client's token of the same directory is not this resource's.
    let reply = c
        .join(
            "realtime:notes",
            posts("notes"),
            Some(&token(ada.id, ada_session.id, &clients[1])),
        )
        .await;
    assert!(
        reply["response"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("invalid_token")
    );
    let reply = c
        .join("realtime:notes", posts("notes"), Some(&ada_token))
        .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    lab.feed.events.push(sqlite_change(
        2,
        "notes",
        json!({ "id": 1, "user_id": ada.id }),
    ));
    lab.feed.events.push(sqlite_change(
        3,
        "notes",
        json!({ "id": 2, "user_id": "someone" }),
    ));
    lab.pass().await;
    let got = c.changes().await;
    assert_eq!(got.len(), 1, "the owner rule on sub = the person's id");
    let (_, list) = lab.api("GET", "/realtime/changes/connections", None).await;
    assert_eq!(
        list["connections"][0]["subject"],
        ada.id.to_string().as_str()
    );

    // The session ends: closed within the recheck.
    lab.h
        .store
        .end_realm_session(ada.id, ada_session.id)
        .await
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        seen.extend(c.beat().await);
        lab.advance(31_000);
    }
    seen.extend(c.drain().await);
    let tags: Vec<String> = seen.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:token_revoked", "phx_close"]);

    // A disabled person: the same.
    lab.sync();
    let grace = person("grace@example.com");
    lab.h.store.create_realm_user(&grace, None).await.unwrap();
    let grace_session = session(grace.id);
    lab.h
        .store
        .create_realm_session(&grace_session, None, None)
        .await
        .unwrap();
    let mut d = lab.connect("1.0.0").await;
    let reply = d
        .join(
            "realtime:notes",
            posts("notes"),
            Some(&token(grace.id, grace_session.id, &clients[0])),
        )
        .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    lab.h
        .store
        .set_realm_user_disabled(realm_id, grace.id, true, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        seen.extend(d.beat().await);
        lab.advance(31_000);
    }
    seen.extend(d.drain().await);
    let tags: Vec<String> = seen.iter().map(Got::tag).collect();
    assert_eq!(tags, ["system:token_revoked", "phx_close"]);
}

/// Replays and column lookups of a PostgreSQL stream against the test's database, through a
/// runner double like the tail's.
struct PgReplayer {
    events: Mutex<Vec<Value>>,
    runner: PgRunner,
    target: PgTarget,
}

#[async_trait]
impl Replayer for PgReplayer {
    async fn read(&self, _: &AppState, _: Target<'_>, after: &str) -> Result<Replayed, String> {
        let all = self.events.lock().unwrap().clone();
        let cursor = |e: &Value| e["cursor"].as_str().unwrap().to_owned();
        let events: Vec<Value> = all
            .iter()
            .filter(|e| cursor(e).as_str() > after)
            .cloned()
            .collect();
        let batch = Batch {
            last: events.last().map(cursor),
            newest: all.last().map(cursor),
            oldest: None,
            pending: all.len() as u64,
            oldest_ms: None,
            events,
        };
        let first = all.first().map(cursor);
        replayed(Engine::Postgres, after, batch, || async move { Ok(first) }).await
    }

    async fn fan_out(&self, _: &AppState, t: Target<'_>, hub: &Hub, events: &[Value]) -> FanOut {
        let checker = Checker::Postgres {
            runner: &self.runner,
            target: &self.target,
        };
        fan_out(hub, t.stream, t.spec, checker, events, Limits::default()).await
    }

    async fn columns(
        &self,
        _: &AppState,
        _: Target<'_>,
        table: &str,
    ) -> Result<Option<Vec<String>>, String> {
        opngw_control::realtime_changes::check::selectable_columns(
            &self.runner,
            &self.target,
            table,
        )
        .await
    }
}

/// ADR-0170 §2, §4, §8 end to end against PostgreSQL: a change goes through the tail, the RLS
/// check under each subscriber's claims and the socket; each subscriber gets only its rows as
/// read, without the columns its role may not select; filters may name only selectable
/// columns; a replay is checked the same way; a cursor older than the source expires.
#[tokio::test]
async fn postgres_changes_reach_the_socket_through_tail_and_checks() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE TABLE todos (id bigint PRIMARY KEY, owner_id text, title text, secret text); \
         ALTER TABLE todos ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY own ON todos FOR SELECT TO {app} USING (owner_id = auth.uid()); \
         GRANT SELECT (id, owner_id, title) ON todos TO {app}; \
         INSERT INTO todos VALUES (1, 'alice', 'milk', 's1'), (2, 'bob', 'eggs', 's2')",
    )
    .await;
    let lab = Lab::new(&super::super::manifest(true, 1)).await;
    let double = || PgRunner {
        admin: t.runner.admin.clone(),
        password: t.runner.password.clone(),
        claims: AtomicBool::new(true),
        delay: Mutex::new(None),
        hook: Mutex::new(None),
    };
    let target = PgTarget {
        node: t.target.node,
        workload: t.target.workload.clone(),
        database: t.target.database.clone(),
        user: t.target.user.clone(),
        role: t.target.role.clone(),
    };
    let seed = insert(0, "todos", 0, json!({ "id": "0" }));
    let events = vec![
        seed.clone(),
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
    lab.h
        .state
        .realtime
        .sockets
        .set_replayer(Arc::new(PgReplayer {
            events: Mutex::new(events.clone()),
            runner: double(),
            target,
        }));
    let tail = Tail {
        stream: lab.stream.clone(),
        tenant: lab.h.tenant,
        engine: Engine::Postgres,
        holder: "socket-test".into(),
    };
    let store: &SqliteStore = &lab.h.store;
    let hub = Arc::clone(&lab.h.state.realtime.changes);
    let spec = lab.spec.clone();
    let mut memory = Memory::default();
    let run = async |feed: &mut MemoryFeed, memory: &mut Memory| {
        tail::pass(
            store,
            &hub,
            (&tail, memory),
            feed,
            (&spec, t.checker(), Limits::default()),
        )
        .await
        .unwrap()
    };
    let mut feed = MemoryFeed::default();
    feed.events.push(seed);
    run(&mut feed, &mut memory).await;

    let alice_token = lab
        .token(json!({ "sub": "alice", "role": "authenticated" }), 600)
        .await;
    let bob_token = lab
        .token(json!({ "sub": "bob", "role": "authenticated" }), 600)
        .await;
    let todos =
        json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "todos" }] });
    let mut alice = lab.connect("2.0.0").await;
    let mut bob = lab.connect("1.0.0").await;
    assert_eq!(
        alice
            .join("realtime:t", todos.clone(), Some(&alice_token))
            .await["status"],
        "ok"
    );
    assert_eq!(
        bob.join("realtime:t", todos.clone(), Some(&bob_token))
            .await["status"],
        "ok"
    );
    // Filters name selectable columns only: a hidden column is as unknown as a missing one.
    for column in ["secret", "nope"] {
        let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public",
            "table": "todos", "filter": format!("{column}=eq.s1") }] });
        let reply = bob.join("realtime:f", config, None).await;
        assert!(
            reply["response"]["reason"]
                .as_str()
                .unwrap()
                .starts_with("unknown_column"),
            "{reply}"
        );
    }
    let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public",
        "table": "todos", "filter": "owner_id=eq.alice" }] });
    assert_eq!(bob.join("realtime:f", config, None).await["status"], "ok");

    feed.events = events.clone();
    run(&mut feed, &mut memory).await;
    let got = alice.changes().await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        got[0]["data"]["record"],
        json!({ "id": "1", "owner_id": "alice", "title": "milk" }),
        "the row as read under alice's claims, without the hidden column"
    );
    assert_eq!(got[0]["data"]["schema"], "public");
    let got = bob.changes().await;
    assert_eq!(
        got.len(),
        1,
        "bob's own row, and his filter on alice's rows widens nothing: {got:?}"
    );
    assert_eq!(got[0]["data"]["record"]["id"], "2");

    // A replay is checked like live changes.
    let mut late = lab.connect("2.0.0").await;
    let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "todos" }],
        "opngw": { "after": cursor(0x100, 0) } });
    assert_eq!(
        late.join("realtime:t", config, Some(&alice_token)).await["status"],
        "ok"
    );
    let got = late.changes().await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["data"]["record"]["title"], "milk");
    // Older than the source: refetch.
    let config = json!({ "postgres_changes": [{ "event": "*", "schema": "public", "table": "todos" }],
        "opngw": { "after": cursor(0x50, 0) } });
    assert_eq!(
        late.join("realtime:old", config, Some(&alice_token)).await["status"],
        "ok"
    );
    let notice = late.next().await;
    assert_eq!(
        (notice.tag(), &notice.payload()["reason"]),
        ("system:refetch".to_owned(), &json!("cursor_expired"))
    );
    drop((alice, bob, late));
    t.drop().await;
}
