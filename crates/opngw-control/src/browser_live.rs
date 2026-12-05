//! Browser Run Live View (ADR-0130 addendum L1–L2): the runners' reports of their browser
//! sessions (in memory, per runner), the commands to them (open a tunnel, close a session), the
//! tunnels the runners open per viewer, and the signed Live View URLs.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_proto::runner::{BrowserCommand, BrowserSessionsReport, LiveViewMessage};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// A report older than this is forgotten (the runner sends one at least every 10 s).
const STALE: Duration = Duration::from_secs(30);
/// How long a runner may take to open a tunnel it was asked for.
pub const OPEN: Duration = Duration::from_secs(10);
/// Default and longest lifetime of a signed URL (to connect), ms.
pub const URL_LIFETIME_MS: u64 = 300_000;
pub const MAX_URL_LIFETIME_MS: u64 = 3_600_000;

/// The runner's side of an open tunnel: frames to it and from it.
#[derive(Debug)]
pub struct Tunnel {
    pub to_runner: mpsc::Sender<LiveViewMessage>,
    pub from_runner: mpsc::Receiver<LiveViewMessage>,
}

type Waiting = HashMap<String, (Uuid, oneshot::Sender<Tunnel>)>;

/// Live View state of the control plane.
#[derive(Debug, Default)]
pub struct BrowserLive {
    reports: Mutex<HashMap<Uuid, (Instant, BrowserSessionsReport)>>,
    commands: Mutex<HashMap<Uuid, (u64, mpsc::Sender<BrowserCommand>)>>,
    waiting: Mutex<Waiting>,
    generation: std::sync::atomic::AtomicU64,
    /// The console's origin and the key of signed URLs.
    signing: OnceLock<(String, ring::hmac::Key)>,
}

/// A session as one runner reported it.
#[derive(Debug, Clone)]
pub struct Located {
    pub node: Uuid,
    pub session: opngw_proto::runner::BrowserSessionInfo,
}

/// What a signed Live View URL grants (ADR-0130 L2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    #[serde(rename = "t")]
    pub tenant: String,
    /// `<application id>/<environment>`.
    #[serde(rename = "e")]
    pub environment: String,
    #[serde(rename = "s")]
    pub session: String,
    #[serde(rename = "g", default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(rename = "m")]
    pub mode: String,
    /// Unix milliseconds until which it may be used to connect.
    #[serde(rename = "x")]
    pub expires: u64,
    #[serde(rename = "n")]
    pub nonce: String,
}

/// Why a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
    Expired,
}

#[must_use]
pub fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

impl BrowserLive {
    /// Sets the console's origin and derives the URL key from the installation's signing key
    /// (Ed25519 signatures are deterministic, so the key is stable across restarts).
    pub fn configure(&self, origin: &str, signer: &crate::sync::Signer) {
        let secret = signer.sign_message(b"opngw browser live view v1");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let _ = self
            .signing
            .set((origin.trim_end_matches('/').to_owned(), key));
    }

    /// Replaces a runner's report.
    pub fn report(&self, node: Uuid, report: BrowserSessionsReport) {
        self.reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node, (Instant::now(), report));
    }

    /// Every fresh report.
    fn fresh(&self) -> Vec<(Uuid, BrowserSessionsReport)> {
        let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        reports.retain(|_, (at, _)| at.elapsed() < STALE);
        reports
            .iter()
            .map(|(node, (_, report))| (*node, report.clone()))
            .collect()
    }

    /// Sessions and history of an environment (`<application>/<environment>`) of a tenant.
    pub fn environment(
        &self,
        tenant: Uuid,
        environment: &str,
    ) -> (Vec<Located>, Vec<opngw_proto::runner::BrowserHistoryEntry>) {
        let tenant = tenant.to_string();
        let mut sessions = Vec::new();
        let mut history = Vec::new();
        for (node, report) in self.fresh() {
            for session in report.sessions {
                if session.tenant == tenant && session.environment == environment {
                    let mut session = session;
                    // In the order they were opened (stable for runners without open times).
                    session.targets.sort_by_key(|t| t.open_time);
                    sessions.push(Located { node, session });
                }
            }
            // History entries name the environment only; environments belong to one tenant.
            history.extend(
                report
                    .history
                    .into_iter()
                    .filter(|h| h.environment == environment),
            );
        }
        sessions.sort_by_key(|s| s.session.start_time);
        history.sort_by_key(|h| std::cmp::Reverse(h.end_time));
        history.truncate(100);
        (sessions, history)
    }

    /// Where a session of a tenant's environment runs.
    pub fn find(&self, tenant: Uuid, environment: &str, session: &str) -> Option<Located> {
        self.environment(tenant, environment)
            .0
            .into_iter()
            .find(|s| s.session.session_id == session)
    }

    /// Whether a runner reported this session of this tenant and environment.
    pub fn reported_by(&self, node: Uuid, tenant: &str, environment: &str, session: &str) -> bool {
        self.fresh().iter().any(|(n, report)| {
            *n == node
                && report.sessions.iter().any(|s| {
                    s.tenant == tenant && s.environment == environment && s.session_id == session
                })
        })
    }

    /// A runner's command stream; answers its generation for [`Self::unregister`].
    pub fn register(&self, node: Uuid, sender: mpsc::Sender<BrowserCommand>) -> u64 {
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.commands
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node, (generation, sender));
        generation
    }

    /// Forgets a runner's command stream (unless a newer one replaced it) and its report.
    pub fn unregister(&self, node: Uuid, generation: u64) {
        let mut commands = self.commands.lock().unwrap_or_else(PoisonError::into_inner);
        if commands.get(&node).is_some_and(|(g, _)| *g == generation) {
            commands.remove(&node);
        }
    }

    /// Sends a command to a runner.
    ///
    /// # Errors
    ///
    /// The runner has no command stream open.
    pub async fn command(&self, node: Uuid, command: BrowserCommand) -> Result<(), &'static str> {
        let sender = self
            .commands
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&node)
            .map(|(_, s)| s.clone())
            .ok_or("the runner is not connected")?;
        sender
            .send(command)
            .await
            .map_err(|_| "the runner is not connected")
    }

    /// Asks a runner for a tunnel and waits until it opens it.
    ///
    /// # Errors
    ///
    /// The runner is not connected or did not open the tunnel in time.
    pub async fn open(
        &self,
        node: Uuid,
        mut command: BrowserCommand,
    ) -> Result<Tunnel, &'static str> {
        let id = Uuid::new_v4().to_string();
        command.tunnel.clone_from(&id);
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), (node, tx));
        let opened = async {
            self.command(node, command).await?;
            tokio::time::timeout(OPEN, rx)
                .await
                .map_err(|_| "the runner did not open the tunnel")?
                .map_err(|_| "the runner did not open the tunnel")
        }
        .await;
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        opened
    }

    /// A runner opened the tunnel `id`: hands it to the viewer waiting for it. `None` when no
    /// viewer of this runner waits for it.
    pub fn opened(&self, node: Uuid, id: &str, tunnel: Tunnel) -> Option<()> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.get(id).is_none_or(|(n, _)| *n != node) {
            return None;
        }
        let (_, sender) = waiting.remove(id)?;
        sender.send(tunnel).ok()
    }

    /// A signed URL of the console's Live View page and its expiry.
    ///
    /// # Errors
    ///
    /// The control plane has no signing key yet.
    pub fn sign(&self, mut grant: Grant, lifetime_ms: u64) -> Result<(String, u64), String> {
        let (origin, key) = self.signing.get().ok_or("Live View is not configured")?;
        let lifetime = if lifetime_ms == 0 {
            URL_LIFETIME_MS
        } else {
            lifetime_ms.min(MAX_URL_LIFETIME_MS)
        };
        grant.expires = now_ms() + lifetime;
        grant.nonce = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&grant).map_err(|e| e.to_string())?);
        let tag = URL_SAFE_NO_PAD.encode(ring::hmac::sign(key, payload.as_bytes()));
        Ok((
            format!("{origin}/browser/live/{payload}.{tag}"),
            grant.expires,
        ))
    }

    /// The grant of a signed URL's token.
    ///
    /// # Errors
    ///
    /// The token is malformed or forged ([`TokenError::Invalid`]), or its time to connect is
    /// over ([`TokenError::Expired`]).
    pub fn verify(&self, token: &str) -> Result<Grant, TokenError> {
        let (_, key) = self.signing.get().ok_or(TokenError::Invalid)?;
        let (payload, tag) = token.split_once('.').ok_or(TokenError::Invalid)?;
        let tag = URL_SAFE_NO_PAD
            .decode(tag)
            .map_err(|_| TokenError::Invalid)?;
        ring::hmac::verify(key, payload.as_bytes(), &tag).map_err(|_| TokenError::Invalid)?;
        let grant: Grant = URL_SAFE_NO_PAD
            .decode(payload)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(TokenError::Invalid)?;
        if grant.expires < now_ms() {
            return Err(TokenError::Expired);
        }
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> Grant {
        Grant {
            tenant: "t".into(),
            environment: "a/production".into(),
            session: "s".into(),
            target: String::new(),
            mode: "view".into(),
            expires: 0,
            nonce: String::new(),
        }
    }

    #[test]
    fn signed_urls_verify_and_expire() {
        let live = BrowserLive::default();
        assert!(live.sign(grant(), 0).is_err());
        live.configure(
            "https://console.example.com/",
            &crate::sync::Signer::ephemeral(),
        );
        let (url, expires) = live.sign(grant(), 0).unwrap_or_default();
        assert!(url.starts_with("https://console.example.com/browser/live/"));
        assert!(expires > now_ms() + URL_LIFETIME_MS - 5_000);
        let token = url.rsplit('/').next().unwrap_or_default();
        let verified = live.verify(token).map_err(|_| ());
        assert_eq!(verified.map(|g| g.session), Ok("s".to_owned()));
        // Another payload under the same tag is refused.
        let (payload, tag) = token.split_once('.').unwrap_or_default();
        let mut forged = grant();
        forged.mode = "interactive".into();
        forged.expires = u64::MAX;
        let forged_payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap_or_default());
        assert_eq!(
            live.verify(&format!("{forged_payload}.{tag}")),
            Err(TokenError::Invalid)
        );
        assert_ne!(payload, forged_payload);
        // Expired.
        let mut old = grant();
        old.expires = 1;
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&old).unwrap_or_default());
        let key = live.signing.get().map(|(_, k)| k.clone());
        let Some(key) = key else { unreachable!() };
        let tag = URL_SAFE_NO_PAD.encode(ring::hmac::sign(&key, payload.as_bytes()));
        assert_eq!(
            live.verify(&format!("{payload}.{tag}")),
            Err(TokenError::Expired)
        );
        assert_eq!(live.verify("garbage"), Err(TokenError::Invalid));
    }

    #[test]
    fn reports_by_environment() {
        let live = BrowserLive::default();
        let node = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        live.report(
            node,
            BrowserSessionsReport {
                sessions: vec![opngw_proto::runner::BrowserSessionInfo {
                    tenant: tenant.to_string(),
                    environment: "a/production".into(),
                    session_id: "s1".into(),
                    ..Default::default()
                }],
                history: vec![opngw_proto::runner::BrowserHistoryEntry {
                    environment: "a/production".into(),
                    session_id: "s0".into(),
                    ..Default::default()
                }],
            },
        );
        let (sessions, history) = live.environment(tenant, "a/production");
        assert_eq!(sessions.len(), 1);
        assert_eq!(history.len(), 1);
        assert!(
            live.environment(Uuid::new_v4(), "a/production")
                .0
                .is_empty()
        );
        assert!(live.environment(tenant, "a/staging").0.is_empty());
        assert!(
            live.find(tenant, "a/production", "s1")
                .is_some_and(|s| s.node == node)
        );
        assert!(live.reported_by(node, &tenant.to_string(), "a/production", "s1"));
        assert!(!live.reported_by(Uuid::new_v4(), &tenant.to_string(), "a/production", "s1"));
    }

    #[test]
    fn targets_in_the_order_they_were_opened() {
        let live = BrowserLive::default();
        let tenant = Uuid::new_v4();
        let target = |id: &str, open_time| opngw_proto::runner::BrowserTarget {
            target_id: id.into(),
            r#type: "page".into(),
            open_time,
            ..Default::default()
        };
        live.report(
            Uuid::new_v4(),
            BrowserSessionsReport {
                sessions: vec![opngw_proto::runner::BrowserSessionInfo {
                    tenant: tenant.to_string(),
                    environment: "a/production".into(),
                    session_id: "s1".into(),
                    // As Chromium lists them: the newest first.
                    targets: vec![
                        target("third", 30),
                        target("first", 10),
                        target("second", 20),
                    ],
                    ..Default::default()
                }],
                history: Vec::new(),
            },
        );
        let (sessions, _) = live.environment(tenant, "a/production");
        let ids: Vec<&str> = sessions[0]
            .session
            .targets
            .iter()
            .map(|t| t.target_id.as_str())
            .collect();
        assert_eq!(ids, ["first", "second", "third"]);
    }
}
