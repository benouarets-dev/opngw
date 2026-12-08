//! The WebSocket of realtime changes (ADR-0170 §1, §3, §4):
//! `/realtime/v1/websocket?apikey=<public key>&vsn=1.0.0|2.0.0` on the control plane's realtime
//! listener, Phoenix channels as `@supabase/realtime-js` speaks them.
//!
//! A connection names its environment with the public key, joins channels (`phx_join` with
//! `postgres_changes` bindings, an optional `access_token` and the opngw extension
//! `config.opngw {database, after}`), keeps itself alive with `phoenix heartbeat` and refreshes
//! its token with `access_token`. Each channel with bindings is one subscriber of the hub
//! ([`super::subscribers`]); its frames come out of the hub's bounded queue already checked.
//! A refresh with another identity, an invalid token, a revoked one (checked again every
//! [`RECHECK_MS`] and at once after a revoke or rotate in this process) and a rotated public key
//! end the channels with a `system` notice and `phx_close`; a kick, a full queue and a missed
//! heartbeat end the socket.
//!
//! `after` replays the source after the cursor (ADR-0128's `read_events`, at most
//! [`REPLAY_EVENTS`], checked like live events in a hub of its own and admitted by the
//! connection's hub under its claims), then the channel continues live; live frames the replay
//! covered are skipped. A cursor older than the source is `system refetch {reason:
//! cursor_expired}`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use opngw_core::manifest::{ChangeStream, Manifest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth::{self, Environment, Identity};
use super::check::{Checker, FanOut, HubRunner, Limits, PgTarget, fan_out};
use super::filter::Binding;
use super::protocol::{Frame, Vsn};
use super::subscribers::{CloseReason, Delivery, Hub, Outgoing, RateLimit, StreamKey};
use super::{
    BINDINGS_PER_CHANNEL, CHANNELS_PER_CONNECTION, CHECK_CHUNK, CONNECTIONS_PER_ENVIRONMENT,
    CONNECTIONS_PER_TENANT, HEARTBEAT_MS, JOIN_WAIT_MS, JOINS_PER_SECOND, RECHECK_MS,
    REPLAY_EVENTS,
};
use crate::api::AppStateRef;
use crate::changes::Engine;

/// The path of the socket.
pub const PATH: &str = "/realtime/v1/websocket";
/// Largest frame a client may send.
const MAX_FRAME: usize = 64 << 10;
/// How often a connection looks at its clocks (heartbeat, expiry, rechecks).
const TICK: Duration = Duration::from_millis(250);
/// Close codes of the socket.
const CLOSE_HEARTBEAT: u16 = 4000;
const CLOSE_KICKED: u16 = 4001;
const CLOSE_KEY: u16 = 4003;
const CLOSE_SLOW: u16 = 4008;
const CLOSE_NO_JOIN: u16 = 4009;

/// A stream a channel reads, as a replay needs it.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub stream: &'a StreamKey,
    pub manifest: &'a Manifest,
    pub spec: &'a ChangeStream,
    pub engine: Engine,
}

/// What a replay read.
#[derive(Debug, Clone, PartialEq)]
pub enum Replayed {
    /// The cursor is older than the source (or the source was reset), or more than
    /// [`REPLAY_EVENTS`] follow it: the client reloads.
    Expired,
    /// The events after the cursor, and the cursor the read went through.
    Events {
        events: Vec<Value>,
        through: Option<String>,
    },
}

/// Where replays read and check, and what a table's filters may name: the stream's source and
/// runner in production, doubles in tests.
#[async_trait]
pub trait Replayer: Send + Sync {
    /// Events after `after`, at most [`REPLAY_EVENTS`].
    ///
    /// # Errors
    ///
    /// The source cannot be read.
    async fn read(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        after: &str,
    ) -> Result<Replayed, String>;

    /// Checks `events` for the subscribers of `hub` (a replay's own) and hands them their rows.
    async fn fan_out(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        hub: &Hub,
        events: &[Value],
    ) -> FanOut;

    /// The columns of `table` (as the stream names it) a filter may name: those the
    /// application role may select. `Ok(None)`: no such table; an error: unknown, the filter
    /// is not checked (it only ever narrows).
    ///
    /// # Errors
    ///
    /// The table cannot be looked at now.
    async fn columns(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        table: &str,
    ) -> Result<Option<Vec<String>>, String>;
}

/// The stream's source and the runner hub.
#[derive(Debug, Default)]
pub struct SourceReplayer;

async fn pg_target(state: &crate::api::AppState, target: Target<'_>) -> Result<PgTarget, String> {
    let (application, environment, resource) = target.stream;
    crate::changes::postgres::target(
        state,
        *application,
        target.manifest,
        (environment, resource),
    )
    .await?
    .map(|t| PgTarget::of(&t))
    .ok_or_else(|| "the database does not run".to_owned())
}

#[async_trait]
impl Replayer for SourceReplayer {
    async fn read(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        after: &str,
    ) -> Result<Replayed, String> {
        let (application, environment, resource) = target.stream;
        let read = |after: Option<String>, limit: usize| async move {
            crate::changes::read_events(
                state,
                (*application, target.manifest),
                (environment, resource),
                (after.as_deref(), limit),
            )
            .await
            .map_err(|e| match e {
                crate::changes::ReadError::NotFound => "no such stream".to_owned(),
                crate::changes::ReadError::NotRunning => "the database does not run".to_owned(),
                crate::changes::ReadError::Invalid(m)
                | crate::changes::ReadError::Unavailable(m) => m,
            })
        };
        let batch = read(Some(after.to_owned()), REPLAY_EVENTS).await?;
        Ok(replayed(target.engine, after, batch, || async {
            // PostgreSQL's source names no oldest cursor: its first change is.
            read(None, 1).await.map(|b| b.last)
        })
        .await?)
    }

    async fn fan_out(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        hub: &Hub,
        events: &[Value],
    ) -> FanOut {
        match target.engine {
            Engine::Sqlite => {
                fan_out(
                    hub,
                    target.stream,
                    target.spec,
                    Checker::Sqlite,
                    events,
                    Limits::default(),
                )
                .await
            }
            Engine::Postgres => {
                let pg = match pg_target(state, target).await {
                    Ok(pg) => pg,
                    Err(error) => {
                        return FanOut {
                            error: Some(error),
                            ..FanOut::default()
                        };
                    }
                };
                let runner = HubRunner(state);
                let checker = Checker::Postgres {
                    runner: &runner,
                    target: &pg,
                };
                fan_out(
                    hub,
                    target.stream,
                    target.spec,
                    checker,
                    events,
                    Limits::default(),
                )
                .await
            }
        }
    }

    async fn columns(
        &self,
        state: &crate::api::AppState,
        target: Target<'_>,
        table: &str,
    ) -> Result<Option<Vec<String>>, String> {
        if target.engine != Engine::Postgres {
            return Err("SQLite tables are not looked at".into());
        }
        let pg = pg_target(state, target).await?;
        super::check::selectable_columns(&HubRunner(state), &pg, table).await
    }
}

/// Whether a read after `after` is a replay or too old (§4): the source lost events after the
/// cursor (SQLite: its oldest event is past it, or its newest before it; PostgreSQL: its first
/// change is past it, its newest before it, or it is empty), or more than [`REPLAY_EVENTS`]
/// follow it.
///
/// # Errors
///
/// `oldest` failed.
pub async fn replayed<F, Fut>(
    engine: Engine,
    after: &str,
    batch: crate::changes::Batch,
    oldest: F,
) -> Result<Replayed, String>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = Result<Option<String>, String>> + Send,
{
    let lost = match engine {
        Engine::Sqlite => super::tail::sqlite_lost(after, &batch),
        Engine::Postgres => match batch.newest.as_deref() {
            None => true,
            Some(newest) if newest < after => true,
            Some(_) => oldest().await?.is_none_or(|first| first.as_str() > after),
        },
    };
    let more = batch.last.is_some() && batch.last != batch.newest;
    if lost || more {
        return Ok(Replayed::Expired);
    }
    Ok(Replayed::Events {
        through: batch.last.or_else(|| Some(after.to_owned())),
        events: batch.events,
    })
}

/// What the connections registry tells a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    /// Closed by the API (§7).
    Kick,
    /// Tokens or the key changed in this process: check now.
    Recheck,
}

#[derive(Debug)]
struct Entry {
    env: Environment,
    subject: Option<String>,
    connected_at: OffsetDateTime,
    /// Channels by topic, with the resource of their bindings.
    channels: HashMap<String, Option<String>>,
    dropped: u64,
    control: mpsc::UnboundedSender<Control>,
}

/// An open connection as the API lists it (§7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ConnectionView {
    pub id: Uuid,
    /// `sub` of its token; null without one.
    pub subject: Option<String>,
    pub connected_at: String,
    /// Joined channels.
    pub channels: u64,
    /// Channels with `postgres_changes` bindings, and the resources they read.
    pub subscriptions: u64,
    pub resources: Vec<String>,
    /// Events dropped by its rate limit (§3).
    pub dropped: u64,
}

/// The realtime connections of this process: their limits (§3), the list and kick of the API
/// (§7), and where replays read.
pub struct Sockets {
    entries: Mutex<HashMap<Uuid, Entry>>,
    /// Connections per environment and per tenant.
    limits: Mutex<(usize, usize)>,
    replayer: RwLock<Arc<dyn Replayer>>,
}

impl std::fmt::Debug for Sockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sockets").finish_non_exhaustive()
    }
}

impl Default for Sockets {
    fn default() -> Self {
        Self::new(CONNECTIONS_PER_ENVIRONMENT, CONNECTIONS_PER_TENANT)
    }
}

/// A connection's place in the registry; leaving it (dropped) frees it.
struct Admitted {
    sockets: Arc<Sockets>,
    id: Uuid,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.sockets.lock().remove(&self.id);
    }
}

impl Sockets {
    #[must_use]
    pub fn new(per_environment: usize, per_tenant: usize) -> Self {
        Self {
            entries: Mutex::default(),
            limits: Mutex::new((per_environment, per_tenant)),
            replayer: RwLock::new(Arc::new(SourceReplayer)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Connections per environment and per tenant from now on.
    pub fn set_limits(&self, per_environment: usize, per_tenant: usize) {
        *self.limits.lock().unwrap_or_else(PoisonError::into_inner) = (per_environment, per_tenant);
    }

    /// Connections per environment and per tenant.
    #[must_use]
    pub fn limits(&self) -> (usize, usize) {
        *self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where replays read from now on (tests).
    pub fn set_replayer(&self, replayer: Arc<dyn Replayer>) {
        *self
            .replayer
            .write()
            .unwrap_or_else(PoisonError::into_inner) = replayer;
    }

    fn replayer(&self) -> Arc<dyn Replayer> {
        Arc::clone(&self.replayer.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Registers a connection within the limits; `too_many_connections` beyond them.
    fn admit(
        self: &Arc<Self>,
        env: &Environment,
        subject: Option<String>,
    ) -> Result<(Admitted, mpsc::UnboundedReceiver<Control>), &'static str> {
        let (per_environment, per_tenant) =
            *self.limits.lock().unwrap_or_else(PoisonError::into_inner);
        let mut entries = self.lock();
        let (mut in_environment, mut in_tenant) = (0, 0);
        for e in entries.values() {
            if e.env.tenant == env.tenant {
                in_tenant += 1;
                if e.env.application == env.application && e.env.environment == env.environment {
                    in_environment += 1;
                }
            }
        }
        if in_environment >= per_environment || in_tenant >= per_tenant {
            return Err("too_many_connections");
        }
        let (control, receiver) = mpsc::unbounded_channel();
        let id = Uuid::now_v7();
        entries.insert(
            id,
            Entry {
                env: env.clone(),
                subject,
                connected_at: crate::clock::now(),
                channels: HashMap::new(),
                dropped: 0,
                control,
            },
        );
        Ok((
            Admitted {
                sockets: Arc::clone(self),
                id,
            },
            receiver,
        ))
    }

    fn update(&self, id: Uuid, f: impl FnOnce(&mut Entry)) {
        if let Some(e) = self.lock().get_mut(&id) {
            f(e);
        }
    }

    /// The open connections of an environment, oldest first.
    #[must_use]
    pub fn connections(&self, application: Uuid, environment: &str) -> Vec<ConnectionView> {
        let entries = self.lock();
        let mut out: Vec<ConnectionView> = entries
            .iter()
            .filter(|(_, e)| e.env.application == application && e.env.environment == environment)
            .map(|(id, e)| {
                let mut resources: Vec<String> = e.channels.values().flatten().cloned().collect();
                resources.sort();
                let subscriptions = resources.len() as u64;
                resources.dedup();
                ConnectionView {
                    id: *id,
                    subject: e.subject.clone(),
                    connected_at: crate::clock::format(e.connected_at),
                    channels: e.channels.len() as u64,
                    subscriptions,
                    resources,
                    dropped: e.dropped,
                }
            })
            .collect();
        out.sort_by_key(|c| c.id);
        out
    }

    /// Open connections with a subscription on a stream, and their subscriptions.
    #[must_use]
    pub fn counts(&self, (application, environment, resource): &StreamKey) -> (u64, u64) {
        let entries = self.lock();
        let mut connections = 0;
        let mut subscriptions = 0;
        for e in entries
            .values()
            .filter(|e| e.env.application == *application && e.env.environment == *environment)
        {
            let n = e
                .channels
                .values()
                .filter(|r| r.as_deref() == Some(resource.as_str()))
                .count() as u64;
            if n > 0 {
                connections += 1;
                subscriptions += n;
            }
        }
        (connections, subscriptions)
    }

    /// Closes a connection of an environment; false when it has none of that id.
    pub fn kick(&self, application: Uuid, environment: &str, id: Uuid) -> bool {
        self.lock()
            .get(&id)
            .filter(|e| e.env.application == application && e.env.environment == environment)
            .is_some_and(|e| e.control.send(Control::Kick).is_ok())
    }

    /// Lets the connections of an environment check their tokens and key now (after a revoke or
    /// a rotate in this process).
    pub fn recheck(&self, application: Uuid, environment: &str) {
        for e in self.lock().values() {
            if e.env.application == application && e.env.environment == environment {
                let _ = e.control.send(Control::Recheck);
            }
        }
    }
}

/// The query of the socket's URL.
#[derive(Debug, Default, Deserialize)]
pub struct Connect {
    pub apikey: Option<String>,
    pub vsn: Option<String>,
    /// For clients that connect before they join (§1).
    pub access_token: Option<String>,
}

fn refuse(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": code, "message": message.into() })),
    )
        .into_response()
}

/// `GET /realtime/v1/websocket`: the upgrade, after the public key, the version, the token of
/// the URL if any, and the connection limits.
pub async fn websocket(
    State(state): State<AppStateRef>,
    Query(query): Query<Connect>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let vsn = match Vsn::parse(query.vsn.as_deref()) {
        Ok(vsn) => vsn,
        Err(message) => return refuse(StatusCode::BAD_REQUEST, "invalid_vsn", message),
    };
    let Some(apikey) = query
        .apikey
        .filter(|k| k.starts_with(auth::PUBLIC_KEY_PREFIX))
    else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "apikey must be the environment's realtime public key (rtpk_…)",
        );
    };
    let key = match state.runners.realtime_change_key_by_public(&apikey).await {
        Ok(Some(key)) => key,
        Ok(None) => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "invalid_api_key",
                "no environment has this realtime public key",
            );
        }
        Err(e) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                e.to_string(),
            );
        }
    };
    let env = Environment::from(&key);
    let hub = Arc::clone(&state.realtime.changes);
    let token = query.access_token.filter(|t| !t.trim().is_empty());
    let identity = match &token {
        Some(t) => match auth::authenticate(&state, &env, Some(t), hub.now_ms()).await {
            Ok(identity) => Some(identity),
            Err(message) => return refuse(StatusCode::UNAUTHORIZED, "invalid_token", message),
        },
        None => None,
    };
    let sockets = Arc::clone(&state.realtime.sockets);
    let (admitted, control) =
        match sockets.admit(&env, identity.as_ref().and_then(Identity::subject)) {
            Ok(admitted) => admitted,
            Err(code) => {
                return refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    code,
                    "the environment or tenant has as many realtime connections as it may",
                );
            }
        };
    upgrade
        .max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| async move {
            let now = hub.now_ms();
            let (frames, receiver) = mpsc::channel(64);
            let mut connection = Connection {
                id: admitted.id,
                state,
                hub,
                env,
                vsn,
                token: token.filter(|_| identity.is_some()),
                identity,
                channels: HashMap::new(),
                rate: Arc::new(RateLimit::default()),
                frames,
                joins: VecDeque::new(),
                opened: now,
                heartbeat: now,
                checked: now,
                joined: false,
            };
            connection.run(socket, receiver, control).await;
            drop(admitted);
        })
}

/// The socket's route, for the realtime listener.
pub fn public_router() -> Router<AppStateRef> {
    Router::new().route(PATH, get(websocket))
}

/// A frame of a channel's subscriber, or its end.
enum Forwarded {
    Frame(u64, Outgoing),
    Closed(u64, Option<CloseReason>),
}

/// Why a connection ends.
enum End {
    /// Close the socket with a code and reason.
    Close(u16, &'static str),
    /// The socket is gone.
    Gone,
}

#[derive(Debug)]
struct Channel {
    join_ref: Option<String>,
    /// Its subscriber in the hub (a channel without bindings has none).
    sub: Option<u64>,
    resource: Option<String>,
    /// The cursor a replay went through: live frames up to it are skipped.
    through: Option<String>,
}

/// A join that passed its checks.
struct Joining {
    identity: Option<(Identity, Option<String>)>,
    stream: Option<Subscribed>,
    echo: Vec<Value>,
}

struct Subscribed {
    stream: StreamKey,
    manifest: Manifest,
    spec: ChangeStream,
    engine: Engine,
    bindings: Vec<Binding>,
    after: Option<String>,
}

struct Connection {
    id: Uuid,
    state: AppStateRef,
    hub: Arc<Hub>,
    env: Environment,
    vsn: Vsn,
    /// The token of `identity`, to skip refreshes with the same one.
    token: Option<String>,
    identity: Option<Identity>,
    channels: HashMap<String, Channel>,
    rate: Arc<RateLimit>,
    frames: mpsc::Sender<Forwarded>,
    /// Joins of the last second (hub clock).
    joins: VecDeque<i64>,
    opened: i64,
    heartbeat: i64,
    checked: i64,
    joined: bool,
}

fn message_of(code: &str) -> &'static str {
    match code {
        "subscribed" => "Subscribed to PostgreSQL",
        "token_expired" => "the access token expired; send a new one with access_token",
        "token_revoked" => "the access token was revoked",
        "invalid_token" => "the access token is not valid for this environment",
        "identity_changed" => "an access token of another identity; join again",
        "rate_limited" => "events were dropped: more than 100 per second",
        "checks_behind" => "the checks fell behind; join again and reload",
        "slow_consumer" => "the connection did not read its frames in time",
        "refetch" => "events were missed; reload the data",
        "unavailable" => "realtime changes are not available for this database now",
        "key_rotated" => "the environment's realtime public key was rotated",
        "kicked" => "the connection was closed by an operator",
        _ => "",
    }
}

const fn ok_notice(code: &str) -> bool {
    matches!(code.as_bytes(), b"subscribed" | b"refetch")
}

impl Connection {
    async fn run(
        &mut self,
        mut socket: WebSocket,
        mut frames: mpsc::Receiver<Forwarded>,
        mut control: mpsc::UnboundedReceiver<Control>,
    ) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let end = loop {
            let step = tokio::select! {
                incoming = socket.recv() => match incoming {
                    Some(Ok(Message::Text(text))) => self.handle(&mut socket, text.as_str()).await,
                    Some(Ok(Message::Binary(_))) => {
                        Err(End::Close(1003, "binary frames are not spoken"))
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => Err(End::Gone),
                    Some(Ok(_)) => Ok(()),
                },
                Some(forwarded) = frames.recv() => self.forward(&mut socket, forwarded).await,
                Some(c) = control.recv() => match c {
                    Control::Kick => self.kick(&mut socket).await,
                    Control::Recheck => self.recheck(&mut socket).await,
                },
                _ = tick.tick() => self.tick(&mut socket).await,
            };
            if let Err(end) = step {
                break end;
            }
        };
        for channel in self.channels.values() {
            if let Some(sub) = channel.sub {
                self.hub.unsubscribe(sub);
            }
        }
        if let End::Close(code, reason) = end {
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
        }
    }

    async fn send(&self, socket: &mut WebSocket, frame: &Frame) -> Result<(), End> {
        socket
            .send(Message::Text(self.vsn.encode(frame).into()))
            .await
            .map_err(|_| End::Gone)
    }

    async fn notice(
        &self,
        socket: &mut WebSocket,
        topic: &str,
        code: &str,
        details: &Value,
    ) -> Result<(), End> {
        let join_ref = self.channels.get(topic).and_then(|c| c.join_ref.clone());
        let frame = Frame::system(
            join_ref.as_deref(),
            topic,
            (ok_notice(code), code, message_of(code)),
            details,
        );
        self.send(socket, &frame).await
    }

    /// Ends a channel the connection decided to end: `system {code}`, then `phx_close`.
    async fn close_channel(
        &mut self,
        socket: &mut WebSocket,
        topic: &str,
        code: &str,
    ) -> Result<(), End> {
        self.notice(socket, topic, code, &json!({})).await?;
        let Some(channel) = self.channels.remove(topic) else {
            return Ok(());
        };
        if let Some(sub) = channel.sub {
            self.hub.unsubscribe(sub);
        }
        self.registry_channels();
        self.send(socket, &Frame::close(channel.join_ref.as_deref(), topic))
            .await
    }

    async fn close_channels(&mut self, socket: &mut WebSocket, code: &str) -> Result<(), End> {
        let topics: Vec<String> = self.channels.keys().cloned().collect();
        for topic in topics {
            self.close_channel(socket, &topic, code).await?;
        }
        Ok(())
    }

    fn registry_channels(&self) {
        let channels: HashMap<String, Option<String>> = self
            .channels
            .iter()
            .map(|(t, c)| (t.clone(), c.resource.clone()))
            .collect();
        let subject = self.identity.as_ref().and_then(Identity::subject);
        self.state.realtime.sockets.update(self.id, |e| {
            e.channels = channels;
            e.subject = subject;
        });
    }

    async fn handle(&mut self, socket: &mut WebSocket, text: &str) -> Result<(), End> {
        let Ok(frame) = self.vsn.decode(text) else {
            // Phoenix ignores what it cannot decode.
            return Ok(());
        };
        match (frame.topic.as_str(), frame.event.as_str()) {
            ("phoenix", "heartbeat") => {
                self.heartbeat = self.hub.now_ms();
                self.send(socket, &Frame::reply(&frame, true, json!({})))
                    .await
            }
            (_, "phx_join") => self.join(socket, &frame).await,
            (topic, "phx_leave") => {
                if let Some(channel) = self.channels.remove(topic)
                    && let Some(sub) = channel.sub
                {
                    self.hub.unsubscribe(sub);
                }
                self.registry_channels();
                self.send(socket, &Frame::reply(&frame, true, json!({})))
                    .await
            }
            (_, "access_token") => {
                let token = frame.payload["access_token"].as_str().map(str::to_owned);
                self.refresh(socket, token.as_deref()).await
            }
            (_, "broadcast" | "presence") => {
                let reason = "broadcast and presence are not available on this socket; they are \
                              Durable Objects";
                self.send(
                    socket,
                    &Frame::reply(&frame, false, json!({ "reason": reason })),
                )
                .await
            }
            (_, event) => {
                let reason = format!("unknown event {event:?}");
                self.send(
                    socket,
                    &Frame::reply(&frame, false, json!({ "reason": reason })),
                )
                .await
            }
        }
    }

    /// The identity of a token, reusing the connection's for the same token.
    async fn identity_of(&self, token: Option<&str>) -> Result<(Identity, Option<String>), String> {
        let token = token
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != self.env.public_key);
        if let (Some(t), Some(known), Some(identity)) = (token, &self.token, &self.identity)
            && t == known
        {
            return Ok((identity.clone(), Some(t.to_owned())));
        }
        let identity = auth::authenticate(&self.state, &self.env, token, self.hub.now_ms()).await?;
        Ok((identity, token.map(str::to_owned)))
    }

    /// Takes a new identity: another one than the connection's closes its channels with
    /// subscriptions (§1: no identity switch on an open socket); the same one replaces the
    /// claims of every subscriber (checks in flight under the old claims are discarded).
    async fn take_identity(
        &mut self,
        socket: &mut WebSocket,
        (identity, token): (Identity, Option<String>),
    ) -> Result<(), End> {
        let current = self.identity.clone().unwrap_or_else(Identity::anon);
        if current.claims.identity() == identity.claims.identity() {
            for channel in self.channels.values() {
                if let Some(sub) = channel.sub {
                    // A subscriber closed meanwhile ends through its queue.
                    let _ = self.hub.update_claims(sub, identity.claims.clone());
                }
            }
        } else {
            let topics: Vec<String> = self
                .channels
                .iter()
                .filter(|(_, c)| c.sub.is_some())
                .map(|(t, _)| t.clone())
                .collect();
            for topic in topics {
                self.close_channel(socket, &topic, "identity_changed")
                    .await?;
            }
        }
        self.identity = Some(identity);
        self.token = token;
        self.checked = self.hub.now_ms();
        self.registry_channels();
        Ok(())
    }

    /// `access_token {access_token}` (§1).
    async fn refresh(&mut self, socket: &mut WebSocket, token: Option<&str>) -> Result<(), End> {
        if token.is_some() && token == self.token.as_deref() {
            return Ok(());
        }
        if let Ok(identity) = self.identity_of(token).await {
            return self.take_identity(socket, identity).await;
        }
        // Never keep delivering after a token was refused: the channels end.
        self.close_channels(socket, "invalid_token").await?;
        self.identity = None;
        self.token = None;
        self.registry_channels();
        Ok(())
    }

    async fn join(&mut self, socket: &mut WebSocket, frame: &Frame) -> Result<(), End> {
        let joining = match self.prepare(frame).await {
            Ok(joining) => joining,
            Err(reason) => {
                return self
                    .send(
                        socket,
                        &Frame::reply(frame, false, json!({ "reason": reason })),
                    )
                    .await;
            }
        };
        let topic = frame.topic.clone();
        // A second join of a topic replaces the first.
        if let Some(old) = self.channels.remove(&topic)
            && let Some(sub) = old.sub
        {
            self.hub.unsubscribe(sub);
        }
        if let Some(identity) = joining.identity {
            self.take_identity(socket, identity).await?;
        }
        let claims = self
            .identity
            .as_ref()
            .map_or_else(super::Claims::anon, |i| i.claims.clone());
        let mut channel = Channel {
            join_ref: frame.join_ref.clone().or_else(|| frame.reference.clone()),
            sub: None,
            resource: None,
            through: None,
        };
        if let Some(s) = &joining.stream {
            let mut subscription = self.hub.subscribe(
                s.stream.clone(),
                claims,
                s.bindings.clone(),
                Some(Arc::clone(&self.rate)),
            );
            let id = subscription.id;
            let frames = self.frames.clone();
            tokio::spawn(async move {
                while let Some(frame) = subscription.recv().await {
                    if frames.send(Forwarded::Frame(id, frame)).await.is_err() {
                        return;
                    }
                }
                let _ = frames
                    .send(Forwarded::Closed(id, subscription.closed()))
                    .await;
            });
            channel.sub = Some(id);
            channel.resource = Some(s.stream.2.clone());
        }
        self.channels.insert(topic.clone(), channel);
        self.joined = true;
        self.registry_channels();
        self.send(
            socket,
            &Frame::reply(frame, true, json!({ "postgres_changes": joining.echo })),
        )
        .await?;
        if let Some(s) = joining.stream {
            self.notice(socket, &topic, "subscribed", &json!({}))
                .await?;
            if let Some(after) = &s.after {
                self.replay(socket, &topic, &s, after).await?;
            }
        }
        Ok(())
    }

    /// The checks of a join (§1, §3); the reason of the error reply when one fails.
    #[allow(clippy::too_many_lines)] // one check after the other, in the order of the ADR
    async fn prepare(&mut self, frame: &Frame) -> Result<Joining, String> {
        let now = self.hub.now_ms();
        while self.joins.front().is_some_and(|at| now - at >= 1000) {
            self.joins.pop_front();
        }
        if self.joins.len() >= JOINS_PER_SECOND {
            return Err(format!(
                "rate_limited: at most {JOINS_PER_SECOND} joins per second"
            ));
        }
        self.joins.push_back(now);
        if !frame.topic.starts_with("realtime:") {
            return Err("invalid_topic: topics are realtime:<name>".into());
        }
        if !self.channels.contains_key(&frame.topic)
            && self.channels.len() >= CHANNELS_PER_CONNECTION
        {
            return Err(format!(
                "too_many_channels: at most {CHANNELS_PER_CONNECTION} channels per connection"
            ));
        }
        let config = &frame.payload["config"];
        let bindings: Vec<Value> = match &config["postgres_changes"] {
            Value::Null => Vec::new(),
            Value::Array(items) => items.clone(),
            _ => return Err("invalid_binding: postgres_changes is a list".into()),
        };
        if bindings.len() > BINDINGS_PER_CHANNEL {
            return Err(format!(
                "too_many_bindings: at most {BINDINGS_PER_CHANNEL} postgres_changes per channel"
            ));
        }
        let token = frame.payload["access_token"].as_str();
        let identity = match token {
            Some(t) => Some(
                self.identity_of(Some(t))
                    .await
                    .map_err(|m| format!("invalid_token: {m}"))?,
            ),
            None => None,
        };
        if bindings.is_empty() {
            return Ok(Joining {
                identity,
                stream: None,
                echo: Vec::new(),
            });
        }
        let claims_anon = identity
            .as_ref()
            .map(|(i, _)| &i.claims)
            .or_else(|| self.identity.as_ref().map(|i| &i.claims))
            .is_none_or(super::Claims::is_anon);
        let opngw = &config["opngw"];
        let live = self
            .state
            .hosting
            .live_app_deployment(self.env.application, &self.env.environment)
            .await
            .map_err(|e| format!("unavailable: {e}"))?
            .ok_or("unavailable: the environment has no live deployment")?;
        let manifest = opngw_core::manifest::parse(&live.manifest)
            .map_err(|_| "unavailable: the deployed manifest is not valid for this opngw")?;
        let streams: Vec<(String, ChangeStream, Engine)> = crate::changes::streams_of(&manifest)
            .into_iter()
            .filter(|(_, spec, _)| spec.realtime.is_some())
            .collect();
        let (resource, spec, engine) = match opngw["database"].as_str() {
            Some(name) => streams
                .into_iter()
                .find(|(r, ..)| r == name)
                .ok_or_else(|| format!("unknown_database: {name} has no realtime changes"))?,
            None if streams.len() == 1 => streams.into_iter().next().ok_or("unavailable")?,
            None if streams.is_empty() => {
                return Err(
                    "unavailable: no database of the environment has realtime changes".into(),
                );
            }
            None => {
                return Err(format!(
                    "database_required: name the database in config.opngw.database: {}",
                    streams
                        .iter()
                        .map(|(r, ..)| r.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        };
        let realtime = spec.realtime.clone().unwrap_or_default();
        if claims_anon && !realtime.anon {
            return Err(
                "anon_not_allowed: this database accepts realtime subscribers only with an access \
                 token"
                    .into(),
            );
        }
        let after = match opngw["after"].as_str().filter(|a| !a.is_empty()) {
            None => None,
            Some(after) => {
                let valid = match engine {
                    Engine::Sqlite => crate::changes::sqlite::parse_cursor(after).is_some(),
                    Engine::Postgres => crate::changes::postgres::parse_cursor(after).is_some(),
                };
                if !valid {
                    return Err(format!(
                        "invalid_cursor: not a cursor of this {} stream",
                        engine.as_str()
                    ));
                }
                Some(after.to_owned())
            }
        };
        let stream: StreamKey = (self.env.application, self.env.environment.clone(), resource);
        let listed = spec.realtime_tables().unwrap_or_default().to_vec();
        let replayer = self.state.realtime.sockets.replayer();
        let mut parsed = Vec::new();
        let mut echo = Vec::new();
        for (i, b) in bindings.iter().enumerate() {
            let Some(object) = b.as_object() else {
                return Err("invalid_binding: a postgres_changes binding is an object".into());
            };
            let text = |key: &str| object.get(key).and_then(Value::as_str);
            let event = text("event").unwrap_or("*");
            let schema = text("schema").unwrap_or("public");
            // SQLite's schema is `main`; clients written for Supabase say `public`.
            let schema = match engine {
                Engine::Sqlite if schema == "public" || schema == "main" => "main",
                Engine::Sqlite => {
                    return Err(format!(
                        "unknown_schema: SQLite has only public (main), not {schema}"
                    ));
                }
                Engine::Postgres => schema,
            };
            let table = text("table").filter(|t| !t.is_empty() && *t != "*");
            let filter = text("filter").filter(|f| !f.is_empty());
            let id = u32::try_from(i + 1).unwrap_or(u32::MAX);
            let binding = Binding::new(id, (event, schema, table), filter)
                .map_err(|m| format!("invalid_binding: {m}"))?;
            if let Some(table) = table {
                let name = match engine {
                    Engine::Postgres => format!("{schema}.{table}"),
                    Engine::Sqlite => table.to_owned(),
                };
                let ruled = engine == Engine::Postgres || realtime.rules.contains_key(&name);
                if !(listed.is_empty() || listed.contains(&name)) || !ruled {
                    return Err(format!("unknown_table: {name} is not a realtime table"));
                }
                if let Some(f) = &binding.filter {
                    let target = Target {
                        stream: &stream,
                        manifest: &manifest,
                        spec: &spec,
                        engine,
                    };
                    match replayer.columns(&self.state, target, &name).await {
                        Ok(Some(columns)) if !columns.contains(&f.column) => {
                            return Err(format!(
                                "unknown_column: {name} has no column {}",
                                f.column
                            ));
                        }
                        Ok(None) => {
                            return Err(format!("unknown_table: {name} does not exist"));
                        }
                        Ok(Some(_)) | Err(_) => {}
                    }
                }
            } else if binding.filter.is_some() {
                return Err("invalid_binding: a filter needs a table".into());
            }
            let mut echoed: Map<String, Value> = object.clone();
            echoed.insert("id".into(), json!(id));
            echo.push(Value::Object(echoed));
            parsed.push(binding);
        }
        Ok(Joining {
            identity,
            echo,
            stream: Some(Subscribed {
                stream,
                manifest,
                spec,
                engine,
                bindings: parsed,
                after,
            }),
        })
    }

    /// Replays a new channel's stream after `after` (§4).
    #[allow(clippy::too_many_lines)] // read, then per chunk: check, admit, send
    async fn replay(
        &mut self,
        socket: &mut WebSocket,
        topic: &str,
        s: &Subscribed,
        after: &str,
    ) -> Result<(), End> {
        let Some(sub) = self.channels.get(topic).and_then(|c| c.sub) else {
            return Ok(());
        };
        let Some(snapshot) = self.hub.snapshot_of(sub) else {
            return Ok(());
        };
        let clock = Arc::clone(&self.hub);
        let own = Hub::replay(Arc::new(move || clock.now_ms()));
        let mut replaying = own.subscribe(
            s.stream.clone(),
            (*snapshot.claims).clone(),
            snapshot.bindings.to_vec(),
            None,
        );
        let target = Target {
            stream: &s.stream,
            manifest: &s.manifest,
            spec: &s.spec,
            engine: s.engine,
        };
        let replayer = self.state.realtime.sockets.replayer();
        let (events, through) = match replayer.read(&self.state, target, after).await {
            Ok(Replayed::Events { events, through }) => (events, through),
            Ok(Replayed::Expired) => {
                return self
                    .notice(
                        socket,
                        topic,
                        "refetch",
                        &json!({ "reason": "cursor_expired" }),
                    )
                    .await;
            }
            Err(error) => {
                tracing::debug!(error, "cannot replay realtime changes");
                return self
                    .notice(
                        socket,
                        topic,
                        "refetch",
                        &json!({ "reason": "unavailable" }),
                    )
                    .await;
            }
        };
        let join_ref = self.channels.get(topic).and_then(|c| c.join_ref.clone());
        for chunk in events.chunks(CHECK_CHUNK) {
            let out = replayer.fan_out(&self.state, target, &own, chunk).await;
            while let Some(frame) = replaying.try_recv() {
                match frame {
                    Outgoing::Change { ids, data } => {
                        match self.hub.admit_replay(sub, snapshot.generation) {
                            Delivery::Sent => {
                                let payload = json!({ "ids": ids, "data": data });
                                let frame = Frame::push(
                                    join_ref.as_deref(),
                                    topic,
                                    "postgres_changes",
                                    payload,
                                );
                                self.send(socket, &frame).await?;
                            }
                            Delivery::Dropped => {}
                            Delivery::Stale => {
                                // Only this connection changes the claims; should another way
                                // appear, nothing more goes out under the old ones.
                                return self
                                    .notice(
                                        socket,
                                        topic,
                                        "refetch",
                                        &json!({ "reason": "claims_changed" }),
                                    )
                                    .await;
                            }
                            Delivery::Expired | Delivery::Closed => return Ok(()),
                        }
                    }
                    Outgoing::Notice { code, details } => {
                        self.notice(socket, topic, code, &details).await?;
                    }
                }
            }
            if let Some(reason) = replaying.closed() {
                // A check failed: the subscriber is behind, as it would be live.
                self.hub.close(sub, reason);
                return Ok(());
            }
            if out.error.is_some() {
                self.hub.close(sub, CloseReason::ChecksBehind);
                return Ok(());
            }
            if !out.complete {
                return self
                    .notice(
                        socket,
                        topic,
                        "refetch",
                        &json!({ "reason": "cursor_expired" }),
                    )
                    .await;
            }
        }
        if let Some(channel) = self.channels.get_mut(topic) {
            channel.through = through;
        }
        Ok(())
    }

    /// A frame out of a subscriber's queue.
    async fn forward(&mut self, socket: &mut WebSocket, forwarded: Forwarded) -> Result<(), End> {
        let id = match &forwarded {
            Forwarded::Frame(id, _) | Forwarded::Closed(id, _) => *id,
        };
        let Some((topic, channel)) = self.channels.iter().find(|(_, c)| c.sub == Some(id)) else {
            return Ok(());
        };
        let (topic, join_ref) = (topic.clone(), channel.join_ref.clone());
        match forwarded {
            Forwarded::Frame(_, Outgoing::Change { ids, data }) => {
                let replayed = channel
                    .through
                    .as_deref()
                    .is_some_and(|through| data["cursor"].as_str().is_some_and(|c| c <= through));
                if replayed {
                    return Ok(());
                }
                let frame = Frame::push(
                    join_ref.as_deref(),
                    &topic,
                    "postgres_changes",
                    json!({ "ids": ids, "data": data }),
                );
                self.send(socket, &frame).await
            }
            Forwarded::Frame(_, Outgoing::Notice { code, details }) => {
                if code == "rate_limited" {
                    let dropped = details["dropped"].as_u64().unwrap_or_default();
                    self.state
                        .realtime
                        .sockets
                        .update(self.id, |e| e.dropped += dropped);
                }
                self.notice(socket, &topic, code, &details).await
            }
            Forwarded::Closed(_, reason) => {
                self.channels.remove(&topic);
                self.registry_channels();
                match reason {
                    None | Some(CloseReason::Unsubscribed) => Ok(()),
                    Some(CloseReason::SlowConsumer) => {
                        self.notice_gone(socket, &topic, join_ref.as_deref())
                            .await?;
                        Err(End::Close(CLOSE_SLOW, "slow_consumer"))
                    }
                    // The hub queued the notice of why; the channel ends.
                    Some(_) => {
                        self.send(socket, &Frame::close(join_ref.as_deref(), &topic))
                            .await
                    }
                }
            }
        }
    }

    /// `system slow_consumer` of a channel already removed.
    async fn notice_gone(
        &self,
        socket: &mut WebSocket,
        topic: &str,
        join_ref: Option<&str>,
    ) -> Result<(), End> {
        let code = "slow_consumer";
        let frame = Frame::system(join_ref, topic, (false, code, message_of(code)), &json!({}));
        self.send(socket, &frame).await
    }

    async fn kick(&mut self, socket: &mut WebSocket) -> Result<(), End> {
        self.close_channels(socket, "kicked").await?;
        Err(End::Close(CLOSE_KICKED, "kicked"))
    }

    /// Checks the key and the token again (§2).
    async fn recheck(&mut self, socket: &mut WebSocket) -> Result<(), End> {
        let now = self.hub.now_ms();
        self.checked = now;
        let retry = || now - RECHECK_MS + 5_000;
        match self
            .state
            .runners
            .realtime_change_key(self.env.application, &self.env.environment)
            .await
        {
            Ok(Some(key)) if key.public_key == self.env.public_key => {}
            Ok(_) => {
                self.close_channels(socket, "key_rotated").await?;
                return Err(End::Close(CLOSE_KEY, "key_rotated"));
            }
            Err(error) => {
                tracing::debug!(%error, "cannot check a realtime connection's key");
                self.checked = retry();
                return Ok(());
            }
        }
        let Some(identity) = self.identity.clone() else {
            return Ok(());
        };
        match auth::recheck(&self.state, &self.env, &identity).await {
            Ok(None) => Ok(()),
            Ok(Some(code)) => {
                self.close_channels(socket, code).await?;
                self.identity = None;
                self.token = None;
                self.registry_channels();
                Ok(())
            }
            Err(error) => {
                tracing::debug!(error, "cannot check a realtime connection's token");
                self.checked = retry();
                Ok(())
            }
        }
    }

    async fn tick(&mut self, socket: &mut WebSocket) -> Result<(), End> {
        let now = self.hub.now_ms();
        let subs: Vec<u64> = self.channels.values().filter_map(|c| c.sub).collect();
        self.hub.sweep_some(&subs);
        if now - self.heartbeat >= HEARTBEAT_MS {
            return Err(End::Close(CLOSE_HEARTBEAT, "heartbeat_timeout"));
        }
        if !self.joined && self.identity.is_none() && now - self.opened >= JOIN_WAIT_MS {
            return Err(End::Close(CLOSE_NO_JOIN, "join_timeout"));
        }
        if now - self.checked >= RECHECK_MS {
            self.recheck(socket).await?;
        }
        Ok(())
    }
}
