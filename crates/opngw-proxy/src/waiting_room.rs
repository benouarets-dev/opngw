//! Waiting room for traffic peaks on `opngw-gateway` (PLAN §9.1, M12).
//!
//! Protects capacity-constrained routes (e.g. checkout, ticket launches) by bounding concurrent
//! active users and queuing excess visitors in strict FIFO order. Each visitor receives a signed
//! `opngw_wr` Ed25519 JWS cookie carrying their session id, state (`active` or `queued`), and
//! FIFO ticket number, so reloads preserve their exact queue position without external state.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_core::auth::IdentityKey;
use opngw_core::config::WaitingRoomConfig;
use opngw_identity::jwt::{JwkSet, decode, select_key, verify_signature};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use crate::auth::identity::{IdentitySigner, jwks};

/// Cookie carrying the visitor's signed waiting room ticket or active pass.
pub const COOKIE: &str = "opngw_wr";
const AUDIENCE: &str = "opngw:waiting_room";
/// Queued visitors that do not poll again within 2 minutes release their spot.
const QUEUE_STALE_SECS: u64 = 120;
/// Maximum tracked routes in memory.
const MAX_ROOMS: usize = 2_048;
/// Maximum queued visitors tracked per route.
const MAX_QUEUED_PER_ROOM: usize = 65_536;
/// Default browser auto-refresh interval while waiting (seconds).
const DEFAULT_REFRESH_SECS: u32 = 10;

/// Verdict of the waiting room for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitingRoomDecision {
    /// Visitor holds an active slot: forward to upstream and refresh `Set-Cookie`.
    Admit {
        /// `Set-Cookie` header value.
        set_cookie: String,
        /// Current number of active users in this room.
        active_users: u32,
        /// Current number of queued users in this room.
        queued_users: u32,
    },
    /// Room is at capacity: serve the waiting room page or JSON status with `Set-Cookie`.
    Wait {
        /// `Set-Cookie` header value preserving FIFO ticket.
        set_cookie: String,
        /// 1-based position in the FIFO queue.
        position: u32,
        /// Estimated wait time in seconds.
        estimated_wait_seconds: u32,
        /// Suggested reload / `Retry-After` interval in seconds.
        refresh_seconds: u32,
        /// Current number of active users in this room.
        active_users: u32,
        /// Current number of queued users in this room.
        queued_users: u32,
    },
}

#[derive(Debug, Default)]
struct RoomState {
    /// Active sessions: `session_id -> expires_at_secs`.
    active: HashMap<String, u64>,
    /// Queued sessions: `session_id -> (ticket, last_seen_secs)`.
    queued: HashMap<String, (u64, u64)>,
    /// Monotonic FIFO ticket counter.
    next_ticket: u64,
    /// Current 60-second admission window (`now_secs / 60`).
    minute_bucket: u64,
    /// New admissions granted in `minute_bucket`.
    admitted_in_minute: u32,
    /// Last activity timestamp for eviction.
    last_used: u64,
}

impl RoomState {
    fn prune(&mut self, now: u64) {
        self.active.retain(|_, &mut exp| exp > now);
        self.queued
            .retain(|_, &mut (_, seen)| now.saturating_sub(seen) <= QUEUE_STALE_SECS);
        let minute = now / 60;
        if self.minute_bucket != minute {
            self.minute_bucket = minute;
            self.admitted_in_minute = 0;
        }
        self.last_used = now;
    }

    fn can_admit_new(&self, config: &WaitingRoomConfig) -> bool {
        self.active.len() < usize::try_from(config.max_active_users).unwrap_or(usize::MAX)
            && self.admitted_in_minute < config.new_users_per_minute
    }

    fn front_ticket(&self) -> Option<u64> {
        self.queued.values().map(|(ticket, _)| *ticket).min()
    }

    fn position_of(&self, ticket: u64) -> u32 {
        let ahead = self.queued.values().filter(|(t, _)| *t < ticket).count();
        u32::try_from(ahead.saturating_add(1)).unwrap_or(u32::MAX)
    }

    fn counts(&self) -> (u32, u32) {
        (
            u32::try_from(self.active.len()).unwrap_or(u32::MAX),
            u32::try_from(self.queued.len()).unwrap_or(u32::MAX),
        )
    }
}

/// Decoded and verified claims from an incoming `opngw_wr` cookie.
struct Pass {
    sid: String,
    active: bool,
    ticket: u64,
}

fn random_id() -> String {
    let mut buf = [0u8; 12];
    let _ = SystemRandom::new().fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn sign_pass(
    signer: &IdentitySigner,
    (host, route): (&str, &str),
    sid: &str,
    active: bool,
    ticket: u64,
    (now, ttl): (u64, u64),
) -> String {
    let claims = json!({
        "iss": opngw_identity::ISSUER,
        "aud": AUDIENCE,
        "host": host,
        "route": route,
        "sid": sid,
        "state": if active { "active" } else { "queued" },
        "ticket": ticket,
        "iat": now,
        "exp": now.saturating_add(ttl),
    });
    signer.sign(&claims)
}

fn verify_pass(
    cookies: &str,
    keys: &[IdentityKey],
    host: &str,
    route: &str,
    now: u64,
) -> Option<Pass> {
    if cookies.is_empty() {
        return None;
    }
    let set: JwkSet = serde_json::from_value(jwks(keys)).ok()?;
    for (name, value) in cookies
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
    {
        if name != COOKIE {
            continue;
        }
        let Ok(token) = decode(value.trim()) else {
            continue;
        };
        if token.alg != "EdDSA" {
            continue;
        }
        let Some(key) = select_key(&set, token.kid.as_deref()) else {
            continue;
        };
        if verify_signature(&token, key).is_err() {
            continue;
        }
        let c: &Value = token.claims();
        let valid = c["iss"].as_str() == Some(opngw_identity::ISSUER)
            && c["aud"].as_str() == Some(AUDIENCE)
            && c["host"].as_str() == Some(host)
            && c["route"].as_str() == Some(route)
            && c["exp"].as_u64().is_some_and(|exp| now <= exp);
        if !valid {
            continue;
        }
        let Some(sid) = c["sid"].as_str() else {
            continue;
        };
        let active = c["state"].as_str() == Some("active");
        let ticket = c["ticket"].as_u64().unwrap_or(0);
        return Some(Pass {
            sid: sid.to_owned(),
            active,
            ticket,
        });
    }
    None
}

fn format_cookie(token: &str, max_age: u64) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
}

/// Manages bounded per-route waiting rooms on the gateway.
#[derive(Debug, Default)]
pub struct WaitingRooms {
    rooms: Mutex<HashMap<String, RoomState>>,
}

impl WaitingRooms {
    /// Evaluates waiting room admission for one request to `route`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn check(
        &self,
        signer: &IdentitySigner,
        keys: &[IdentityKey],
        host: &str,
        route: &str,
        config: &WaitingRoomConfig,
        cookies: &str,
        now: u64,
    ) -> WaitingRoomDecision {
        let ttl = u64::from(config.session_ttl_seconds);
        let pass = verify_pass(cookies, keys, host, route, now);

        let mut rooms = self.rooms.lock().unwrap_or_else(PoisonError::into_inner);
        if !rooms.contains_key(route)
            && rooms.len() >= MAX_ROOMS
            && let Some(oldest) = rooms
                .iter()
                .min_by_key(|(_, r)| r.last_used)
                .map(|(k, _)| k.clone())
        {
            rooms.remove(&oldest);
        }
        let room = rooms.entry(route.to_owned()).or_default();
        room.prune(now);

        // 1. Existing active session (or valid active pass from a peer node when slot fits).
        if let Some(pass) = &pass
            && (room.active.contains_key(&pass.sid)
                || (pass.active
                    && room.active.len()
                        < usize::try_from(config.max_active_users).unwrap_or(usize::MAX)))
        {
            room.queued.remove(&pass.sid);
            room.active
                .insert(pass.sid.clone(), now.saturating_add(ttl));
            let token = sign_pass(
                signer,
                (host, route),
                &pass.sid,
                true,
                pass.ticket,
                (now, ttl),
            );
            let (active_users, queued_users) = room.counts();
            return WaitingRoomDecision::Admit {
                set_cookie: format_cookie(&token, ttl),
                active_users,
                queued_users,
            };
        }

        // 2. Determine visitor session id & FIFO ticket.
        let (sid, ticket) = match pass {
            Some(pass) if pass.ticket > 0 => {
                if let Some((existing_ticket, seen)) = room.queued.get_mut(&pass.sid) {
                    *seen = now;
                    (pass.sid, *existing_ticket)
                } else {
                    (pass.sid, pass.ticket)
                }
            }
            _ => {
                room.next_ticket = room.next_ticket.saturating_add(1);
                (random_id(), room.next_ticket)
            }
        };

        // 3. Admit immediately if capacity + rate budget allow and this visitor is at the front.
        let is_front = room.front_ticket().is_none_or(|front| ticket <= front);
        if room.can_admit_new(config) && is_front {
            room.queued.remove(&sid);
            room.active.insert(sid.clone(), now.saturating_add(ttl));
            room.admitted_in_minute = room.admitted_in_minute.saturating_add(1);
            let token = sign_pass(signer, (host, route), &sid, true, ticket, (now, ttl));
            let (active_users, queued_users) = room.counts();
            return WaitingRoomDecision::Admit {
                set_cookie: format_cookie(&token, ttl),
                active_users,
                queued_users,
            };
        }

        // 4. Keep or place visitor in the FIFO queue.
        if room.queued.len() < MAX_QUEUED_PER_ROOM || room.queued.contains_key(&sid) {
            room.queued.insert(sid.clone(), (ticket, now));
        }
        let position = room.position_of(ticket);
        let rate = u64::from(config.new_users_per_minute.max(1));
        let estimated_wait_seconds =
            u32::try_from((u64::from(position) * 60).div_ceil(rate)).unwrap_or(u32::MAX);
        let refresh_seconds = estimated_wait_seconds.clamp(5, DEFAULT_REFRESH_SECS);
        let queue_ttl = u64::from(estimated_wait_seconds)
            .saturating_add(QUEUE_STALE_SECS)
            .clamp(300, 3600);
        let token = sign_pass(signer, (host, route), &sid, false, ticket, (now, queue_ttl));
        let (active_users, queued_users) = room.counts();
        WaitingRoomDecision::Wait {
            set_cookie: format_cookie(&token, queue_ttl),
            position,
            estimated_wait_seconds,
            refresh_seconds,
            active_users,
            queued_users,
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders the accessible, auto-refreshing HTML waiting room page and its CSP style nonce.
#[must_use]
pub fn page(
    config: &WaitingRoomConfig,
    position: u32,
    estimated_wait_seconds: u32,
    refresh_seconds: u32,
) -> (String, String) {
    let nonce = random_id();
    let title = if config.title.trim().is_empty() {
        "You are in the waiting room"
    } else {
        config.title.trim()
    };
    let message = if config.message.trim().is_empty() {
        "Traffic is currently high. You are in line and will be forwarded automatically as soon as a spot opens."
    } else {
        config.message.trim()
    };
    let wait_label = if estimated_wait_seconds < 60 {
        format!("about {estimated_wait_seconds} seconds")
    } else {
        let mins = estimated_wait_seconds.div_ceil(60);
        format!("about {mins} minute{}", if mins == 1 { "" } else { "s" })
    };
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="{refresh_seconds}">
<title>{title}</title>
<style nonce="{nonce}">
body{{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,sans-serif;background:#fafafa;color:#1a1a1a}}
main{{max-width:30rem;padding:2rem;text-align:center}}
.card{{margin-top:1.25rem;padding:1rem;border:1px solid #d4d4d8;border-radius:.5rem}}
.metric{{font-size:1.5rem;font-weight:700;margin:.25rem 0}}
.hint{{font-size:.875rem;color:#52525b}}
@media (prefers-color-scheme:dark){{body{{background:#111;color:#eee}}.card{{border-color:#3f3f46}}.hint{{color:#a1a1aa}}}}
</style>
</head>
<body>
<main>
<h1>{title}</h1>
<p>{message}</p>
<div class="card" role="status" aria-live="polite">
<div>Position in line</div>
<div class="metric">#{position}</div>
<div>Estimated wait: <strong>{wait_label}</strong></div>
</div>
<p class="hint">This page refreshes automatically every {refresh_seconds} seconds. Keeping cookies enabled preserves your place in line.</p>
</main>
</body>
</html>
"#,
        title = escape(title),
        message = escape(message),
    );
    (html, nonce)
}

/// Strict `Content-Security-Policy` for the waiting room HTML page.
#[must_use]
pub fn policy(nonce: &str) -> String {
    format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; base-uri 'none'; frame-ancestors 'none'"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> IdentitySigner {
        IdentitySigner::ephemeral().unwrap()
    }

    fn config(max_active_users: u32, new_users_per_minute: u32) -> WaitingRoomConfig {
        WaitingRoomConfig {
            enabled: true,
            max_active_users,
            new_users_per_minute,
            session_ttl_seconds: 60,
            title: "Launch Queue".into(),
            message: "Hang tight!".into(),
        }
    }

    fn cookie_pair(set_cookie: &str) -> String {
        set_cookie.split(';').next().unwrap().to_owned()
    }

    #[test]
    fn enforces_capacity_fifo_order_and_slot_release() {
        let s = signer();
        let keys = [s.public_key().clone()];
        let rooms = WaitingRooms::default();
        let cfg = config(1, 10);
        let now = 1_700_000_000;

        // Visitor A gets the single active slot immediately.
        let WaitingRoomDecision::Admit {
            set_cookie: cookie_a,
            active_users,
            queued_users,
        } = rooms.check(
            &s,
            &keys,
            "shop.example",
            "shop.example/drop",
            &cfg,
            "",
            now,
        )
        else {
            panic!("expected visitor A to be admitted");
        };
        assert_eq!((active_users, queued_users), (1, 0));

        // Visitor A keeps their active slot on subsequent requests.
        assert!(matches!(
            rooms.check(
                &s,
                &keys,
                "shop.example",
                "shop.example/drop",
                &cfg,
                &cookie_pair(&cookie_a),
                now + 5,
            ),
            WaitingRoomDecision::Admit { .. }
        ));

        // Visitors B and C are queued in FIFO order (#1 and #2).
        let WaitingRoomDecision::Wait {
            set_cookie: cookie_b,
            position: pos_b,
            ..
        } = rooms.check(
            &s,
            &keys,
            "shop.example",
            "shop.example/drop",
            &cfg,
            "",
            now + 6,
        )
        else {
            panic!("expected visitor B to wait");
        };
        let WaitingRoomDecision::Wait {
            set_cookie: cookie_c,
            position: pos_c,
            ..
        } = rooms.check(
            &s,
            &keys,
            "shop.example",
            "shop.example/drop",
            &cfg,
            "",
            now + 7,
        )
        else {
            panic!("expected visitor C to wait");
        };
        assert_eq!((pos_b, pos_c), (1, 2));

        // Once visitor A's session expires (after 60 s from now+5 = now+65):
        // Visitor C cannot jump ahead of B while B is still active in the queue.
        let c_retry = rooms.check(
            &s,
            &keys,
            "shop.example",
            "shop.example/drop",
            &cfg,
            &cookie_pair(&cookie_c),
            now + 70,
        );
        assert!(matches!(
            c_retry,
            WaitingRoomDecision::Wait { position: 2, .. }
        ));

        // Visitor B is at the front and gets admitted!
        let b_promoted = rooms.check(
            &s,
            &keys,
            "shop.example",
            "shop.example/drop",
            &cfg,
            &cookie_pair(&cookie_b),
            now + 71,
        );
        assert!(matches!(
            b_promoted,
            WaitingRoomDecision::Admit {
                active_users: 1,
                queued_users: 1,
                ..
            }
        ));
    }

    #[test]
    fn page_escapes_custom_text_and_sets_meta_refresh() {
        let mut cfg = config(10, 5);
        cfg.title = "Sale <script>".into();
        let (html, nonce) = page(&cfg, 3, 36, 10);
        assert!(html.contains("Sale &lt;script&gt;"));
        assert!(html.contains(r#"http-equiv="refresh" content="10""#));
        assert!(html.contains("#3"));
        assert!(policy(&nonce).contains(&format!("'nonce-{nonce}'")));
    }
}
