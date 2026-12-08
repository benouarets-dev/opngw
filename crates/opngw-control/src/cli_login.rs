//! Browser logins of the command line tool and the docker CLI (ADR-0089, ADR-0077): one device
//! authorization (RFC 8628) approved in the tenant console, one kind of login token (`opngw_rt_…`,
//! a row of `registry_logins`).
//!
//! A login started at the management API (`POST /api/v1/cli/device`, the `opngw` tool) reaches the
//! API as the person and the registry; one started at the registry (`POST /device`, the docker
//! credential helper) reaches only the registry.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::api::{ApiError, AppState};
use crate::audit::AuditEntry;
use crate::auth::{Token, hash_token};
use crate::clock;
use crate::domain::Actor;
use crate::store::{ManagementToken, RegistryLogin};

/// Prefix of login tokens (lets secret scanners recognize them).
pub const PREFIX: &str = "opngw_rt_";
/// A login lasts this long after its last use.
pub const LOGIN_DAYS: i64 = 90;
/// Prefix of platform logins (ADR-0089 addendum 2026-12-08).
pub const PLATFORM_PREFIX: &str = "opngw_pt_";
/// A platform login ends after this long without use…
pub const PLATFORM_IDLE: Duration = Duration::hours(1);
/// …and this long after it began, whatever happens.
pub const PLATFORM_MAX: Duration = Duration::hours(8);
/// Lifetime of a device login request.
pub const DEVICE_MINUTES: i64 = 10;
/// Device logins one address may start within [`RATE_WINDOW`].
const START_LIMIT: usize = 10;
/// Token polls one address may make within [`RATE_WINDOW`] (every 5 s for ten devices).
const POLL_LIMIT: usize = 120;
/// Window of the rate limits.
const RATE_WINDOW: Duration = Duration::minutes(10);
/// Seconds a device waits between polls.
pub const DEVICE_INTERVAL: i64 = 5;
/// Pending device logins at most (the endpoints need no authentication).
const MAX_DEVICES: usize = 1000;
/// Symbols of user codes: no look-alikes (no I, O, 0, 1); 32 symbols keep `% 32` unbiased.
const USER_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// What a login may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoginAccess {
    /// The management API as the person (like a console session, without the account's
    /// credentials) and the registry: `opngw login`.
    Account,
    /// Only the organizations' registries: `opngw registry login` and the docker credential helper.
    Registry,
    /// The platform API as a platform admin, briefly (`opngw login --platform`; ADR-0089
    /// addendum): approved on the platform surface with a confirmation in the app.
    Platform,
}

impl LoginAccess {
    /// Of a stored login.
    #[must_use]
    pub fn of(login: &RegistryLogin) -> Self {
        if login.api {
            Self::Account
        } else {
            Self::Registry
        }
    }
}

/// State of a device login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Waiting for someone signed in to approve or deny it.
    Pending,
    /// Approved; the device collects its token with its next poll.
    Approved,
    /// Denied.
    Denied,
}

/// A device login as the console shows it.
#[derive(Debug, Clone)]
pub struct Device {
    /// `ABCD-EFGH`.
    pub user_code: String,
    /// The client that asks, e.g. `opngw cli` or `docker`.
    pub client: String,
    /// What the login will reach.
    pub access: LoginAccess,
    /// Host name the device reported (shown with the request, to recognize it).
    pub host: Option<String>,
    /// Address the device asked from.
    pub ip: Option<String>,
    /// Start.
    pub created_at: OffsetDateTime,
    /// End of the request.
    pub expires_at: OffsetDateTime,
    /// State.
    pub status: DeviceStatus,
}

#[derive(Debug)]
struct Pending {
    device: Device,
    /// Who approved it.
    user: Option<Uuid>,
    /// Seconds between polls.
    interval: i64,
    last_poll: Option<OffsetDateTime>,
}

/// What a poll of a device finds.
#[derive(Debug)]
pub enum Poll {
    /// Not decided yet.
    Pending,
    /// Polled faster than the interval.
    SlowDown,
    /// Denied.
    Denied,
    /// Unknown, collected or expired.
    Expired,
    /// Approved by `user`; collected with this poll.
    Approved {
        /// The person who approved it.
        user: Uuid,
        /// Client label.
        client: String,
        /// What the login reaches.
        access: LoginAccess,
        /// The device as it asked.
        host: Option<String>,
        ip: Option<String>,
    },
}

/// Pending device logins by the hash of their device code, shared by the API and the registry
/// listener.
#[derive(Debug, Default)]
pub struct Devices {
    pending: Mutex<HashMap<Vec<u8>, Pending>>,
    /// Recent starts and polls by address (rate limits of the unauthenticated endpoints).
    starts: Mutex<HashMap<String, Vec<OffsetDateTime>>>,
    polls: Mutex<HashMap<String, Vec<OffsetDateTime>>>,
}

/// Records a request of `ip` unless it made `limit` within the window; false at the limit.
fn admit(seen: &Mutex<HashMap<String, Vec<OffsetDateTime>>>, ip: &str, limit: usize) -> bool {
    let mut seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = clock::now();
    seen.retain(|_, times| {
        times.retain(|at| now - *at < RATE_WINDOW);
        !times.is_empty()
    });
    let times = seen.entry(ip.to_owned()).or_default();
    if times.len() >= limit {
        return false;
    }
    times.push(now);
    true
}

/// Removes the separators of a user code a person typed and capitalizes it.
pub(crate) fn normalize_user_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub(crate) fn user_code() -> String {
    let bytes = Token::generate().hash;
    let chars: String = bytes[..8]
        .iter()
        .map(|b| char::from(USER_CODE_ALPHABET[usize::from(*b) % 32]))
        .collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

impl Devices {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `ip` may start another device login now (counted).
    pub fn admit_start(&self, ip: &str) -> bool {
        admit(&self.starts, ip, START_LIMIT)
    }

    /// Whether `ip` may poll for a token now (counted).
    pub fn admit_poll(&self, ip: &str) -> bool {
        admit(&self.polls, ip, POLL_LIMIT)
    }

    /// Starts a device login; returns the device code and the request, `None` while too many are
    /// pending.
    pub fn start(
        &self,
        client: String,
        access: LoginAccess,
        host: Option<String>,
        ip: Option<String>,
    ) -> Option<(String, Device)> {
        let mut pending = self.lock();
        let now = clock::now();
        pending.retain(|_, p| p.device.expires_at > now);
        if pending.len() >= MAX_DEVICES {
            return None;
        }
        let code = Token::generate();
        let device = Device {
            user_code: user_code(),
            client,
            access,
            host,
            ip,
            created_at: now,
            expires_at: now + Duration::minutes(DEVICE_MINUTES),
            status: DeviceStatus::Pending,
        };
        pending.insert(
            code.hash,
            Pending {
                device: device.clone(),
                user: None,
                interval: DEVICE_INTERVAL,
                last_poll: None,
            },
        );
        Some((code.secret, device))
    }

    /// A pending, unexpired device login by its user code (separators and case do not matter).
    #[must_use]
    pub fn find(&self, user_code: &str) -> Option<Device> {
        let wanted = normalize_user_code(user_code);
        let now = clock::now();
        self.lock()
            .values()
            .find(|p| {
                normalize_user_code(&p.device.user_code) == wanted && p.device.expires_at > now
            })
            .map(|p| p.device.clone())
    }

    /// Approves (for `user`) or denies a pending device login; `false` if there is none.
    /// `platform` picks platform logins or the others: a surface decides only its own.
    #[must_use]
    pub fn decide(&self, user_code: &str, user: Uuid, approve: bool, platform: bool) -> bool {
        let wanted = normalize_user_code(user_code);
        let mut pending = self.lock();
        let now = clock::now();
        let Some(p) = pending.values_mut().find(|p| {
            normalize_user_code(&p.device.user_code) == wanted
                && p.device.expires_at > now
                && p.device.status == DeviceStatus::Pending
                && (p.device.access == LoginAccess::Platform) == platform
        }) else {
            return false;
        };
        if approve {
            p.device.status = DeviceStatus::Approved;
            p.user = Some(user);
        } else {
            p.device.status = DeviceStatus::Denied;
        }
        true
    }

    /// What the device with this code finds; an approval or denial is handed out once. A
    /// platform login is collected only on the platform surface (`platform`), the others only
    /// elsewhere: to the other side it does not exist.
    pub fn poll(&self, device_code: &str, platform: bool) -> Poll {
        let hash = hash_token(device_code);
        let mut pending = self.lock();
        let now = clock::now();
        let Some(p) = pending.get_mut(&hash) else {
            return Poll::Expired;
        };
        if (p.device.access == LoginAccess::Platform) != platform {
            return Poll::Expired;
        }
        if p.device.expires_at <= now {
            pending.remove(&hash);
            return Poll::Expired;
        }
        match (p.device.status, p.user) {
            (DeviceStatus::Approved, Some(user)) => {
                let device = pending.remove(&hash).map(|p| p.device);
                let Some(device) = device else {
                    return Poll::Expired;
                };
                Poll::Approved {
                    user,
                    client: device.client,
                    access: device.access,
                    host: device.host,
                    ip: device.ip,
                }
            }
            (DeviceStatus::Denied, _) => {
                pending.remove(&hash);
                Poll::Denied
            }
            _ => {
                let early = p
                    .last_poll
                    .is_some_and(|at| now - at < Duration::seconds(p.interval));
                p.last_poll = Some(now);
                if early {
                    p.interval += 5;
                    Poll::SlowDown
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

/// A client label: printable, at most 100 characters.
#[must_use]
pub fn label(client: Option<&str>, fallback: &str) -> String {
    let label: String = client
        .unwrap_or(fallback)
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    if label.trim().is_empty() {
        fallback.to_owned()
    } else {
        label.trim().to_owned()
    }
}

/// The audit action of signing in or out with a login.
fn action(access: LoginAccess, login: bool) -> &'static str {
    match (access, login) {
        (LoginAccess::Account, true) => "cli.login",
        (LoginAccess::Account, false) => "cli.logout",
        (LoginAccess::Registry, true) => "registry.login",
        (LoginAccess::Registry, false) => "registry.logout",
        (LoginAccess::Platform, true) => "platform_login.approve",
        (LoginAccess::Platform, false) => "platform_login.revoke",
    }
}

/// Stores a new login of the actor (limited like `token`, if given; such a login reaches only the
/// registry) and returns its secret.
///
/// # Errors
///
/// Fails if the store does.
pub async fn create(
    state: &AppState,
    actor: &Actor,
    token: Option<&ManagementToken>,
    client: String,
    via: &'static str,
    access: LoginAccess,
) -> Result<String, ApiError> {
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let login = RegistryLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: actor.user.id,
        management_token_id: token.map(|t| t.id),
        label: client,
        api: token.is_none() && access == LoginAccess::Account,
        created_at: now,
        last_used_at: None,
        expires_at: now + Duration::days(LOGIN_DAYS),
    };
    let mut entry = AuditEntry::new(
        Some(actor.user.id),
        action(LoginAccess::of(&login), true),
        format!("registry-login:{}", login.id),
    )
    .after(serde_json::json!({ "label": login.label, "via": via,
        "access": LoginAccess::of(&login), "management_token": login.management_token_id }));
    if let Some(grant) = &actor.grant {
        entry = entry.org(grant.org).tenant(grant.tenant);
    }
    state
        .registry_store
        .create_registry_login(&login, entry)
        .await?;
    Ok(secret)
}

/// Ends a login of its owner and records it.
///
/// # Errors
///
/// Fails if the store does ([`crate::store::StoreError::NotFound`] for another user's login).
pub async fn end(state: &AppState, login: &RegistryLogin) -> Result<(), ApiError> {
    let entry = AuditEntry::new(
        Some(login.user_id),
        action(LoginAccess::of(login), false),
        format!("registry-login:{}", login.id),
    )
    .after(serde_json::json!({ "label": login.label }));
    state
        .registry_store
        .delete_registry_login(login.user_id, login.id, entry)
        .await?;
    Ok(())
}

/// Ends the login with this secret (RFC 7009: unknown tokens are no error).
pub async fn revoke(state: &AppState, secret: &str) {
    if !secret.starts_with(PREFIX) {
        return;
    }
    if let Ok(Some(login)) = state
        .registry_store
        .registry_login(&hash_token(secret))
        .await
        && let Err(e) = end(state, &login).await
    {
        tracing::warn!(error = %e.message(), "logout failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_logins_wait_for_a_decision() {
        let devices = Devices::default();
        let (code, device) = devices
            .start("opngw cli".into(), LoginAccess::Account, None, None)
            .unwrap();
        assert_eq!(device.user_code.len(), 9);
        assert!(matches!(devices.poll(&code, false), Poll::Pending));
        assert!(matches!(devices.poll(&code, false), Poll::SlowDown));
        let typed = device.user_code.to_lowercase().replace('-', " ");
        let found = devices.find(&typed).unwrap();
        assert_eq!(found.client, "opngw cli");
        assert_eq!(found.access, LoginAccess::Account);
        let user = Uuid::now_v7();
        assert!(devices.decide(&typed, user, true, false));
        assert!(!devices.decide(&typed, user, false, false), "decided once");
        assert!(matches!(
            devices.poll(&code, false),
            Poll::Approved { user: u, access: LoginAccess::Account, .. } if u == user
        ));
        assert!(
            matches!(devices.poll(&code, false), Poll::Expired),
            "collected once"
        );
        assert!(matches!(devices.poll("unknown", false), Poll::Expired));

        let (code, device) = devices
            .start("docker".into(), LoginAccess::Registry, None, None)
            .unwrap();
        assert!(devices.decide(&device.user_code, user, false, false));
        assert!(matches!(devices.poll(&code, false), Poll::Denied));
    }

    #[test]
    fn labels_are_printable_and_short() {
        assert_eq!(label(None, "docker"), "docker");
        assert_eq!(label(Some("  "), "docker"), "docker");
        assert_eq!(label(Some("opngw\ncli"), "x"), "opngwcli");
        assert_eq!(label(Some(&"a".repeat(200)), "x").len(), 100);
    }
}
