//! Realtime database changes with row-level security per subscriber (ADR-0170), the control
//! plane's part: a tail per stream with realtime on reads the stream after its own cursor under
//! a lease ([`tail`]), the checks decide per subscriber what it may read ([`check`]), and the
//! subscribers of this process wait for their frames in a bounded queue ([`subscribers`]).
//! Bindings and filters are Supabase's ([`filter`]). Browsers connect over Phoenix channels as
//! `@supabase/realtime-js` speaks them ([`protocol`], [`socket`]) with a directory access token
//! or a changes token ([`auth`]).
//!
//! The limits of ADR-0170 §3 are the constants below; the connections per environment and
//! tenant come from `[realtime.changes]`.

pub mod auth;
pub mod check;
pub mod filter;
pub mod protocol;
pub mod socket;
pub mod subscribers;
pub mod tail;

use std::time::Duration;

pub use check::{Checker, FanOut, HubRunner, Limits, PgTarget, QueryRunner, fan_out};
pub use filter::{Binding, EventKind, Filter, Op};
pub use socket::{ConnectionView, Replayed, Replayer, Sockets};
pub use subscribers::{
    Claims, Clock, CloseReason, Delivery, Hub, Outgoing, RateLimit, Snapshot, StreamKey,
    Subscription,
};

/// Events per second and connection (§3); beyond it events are dropped and the connection gets
/// one `rate_limited {dropped}` notice per second.
pub const EVENTS_PER_SECOND: u32 = 100;
/// Frames a subscriber's queue holds (§3: 256 frames or [`QUEUE_BYTES`]); a full queue closes it
/// (`slow_consumer`).
pub const QUEUE_FRAMES: usize = 256;
/// Bytes a subscriber's queue holds (§3: 1 MiB).
pub const QUEUE_BYTES: usize = 1 << 20;
/// How long after `exp` a subscriber may still refresh its token before it is closed (§1); no
/// event is sent in between.
pub const EXPIRY_GRACE_MS: i64 = 30_000;
/// Values of an `in` filter at most (§1).
pub const MAX_IN_VALUES: usize = 100;
/// Check steps per pass of a tail (§3); the rest waits for the next pass.
pub const CHECK_STEPS: usize = 1_000;
/// `statement_timeout` of a check step (§3: 250 ms). Runners apply at least one second to any
/// statement (opngw-agent's floor); the call's own limit, [`CALL_WAIT`], bounds a call either way.
pub const STEP_TIMEOUT_MS: u32 = 250;
/// How long one runner call of checks may take (§3: 3 s); later, its subscribers are behind.
pub const CALL_WAIT: Duration = Duration::from_secs(3);
/// Statement, claims and parameter bytes of the steps of one runner call, well below what
/// opngw-agent takes in one exchange (80 KiB).
pub const CALL_BYTES: usize = 48 << 10;
/// Events checked together: one step per table and claims set covers at most this many rows.
pub const CHECK_CHUNK: usize = 100;
/// How far a tail may fall behind the stream's head for lack of check budget before its
/// subscribers are closed with `checks_behind` (§3: 10 s).
pub const CHECK_LAG_MS: i64 = 10_000;
/// Open connections per environment (§3), unless `[realtime.changes]` says otherwise.
pub const CONNECTIONS_PER_ENVIRONMENT: usize = 500;
/// Open connections per tenant (§3), unless `[realtime.changes]` says otherwise.
pub const CONNECTIONS_PER_TENANT: usize = 2_000;
/// Channels per connection (§3).
pub const CHANNELS_PER_CONNECTION: usize = 100;
/// `postgres_changes` bindings per channel (§3).
pub const BINDINGS_PER_CHANNEL: usize = 20;
/// Joins per connection and second (§3).
pub const JOINS_PER_SECOND: usize = 10;
/// How long a connection may go without `phoenix heartbeat` (§3).
pub const HEARTBEAT_MS: i64 = 60_000;
/// How long a socket without a token may stay without a join (§1).
pub const JOIN_WAIT_MS: i64 = 10_000;
/// How often the tokens of a connection are checked again: revoked sessions, disabled users,
/// revoked changes tokens and a rotated public key (§2).
pub const RECHECK_MS: i64 = 60_000;
/// Events one `config.opngw.after` replays at most (§4); more means `refetch {reason:
/// cursor_expired}`.
pub const REPLAY_EVENTS: usize = 1_000;
