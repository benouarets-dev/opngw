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
/// Lifetime of a device login request.
pub const DEVICE_MINUTES: i64 = 10;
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
    },
}

/// Pending device logins by the hash of their device code, shared by the API and the registry
/// listener.
#[derive(Debug, Default)]
pub struct Devices {
    pending: Mutex<HashMap<Vec<u8>, Pending>>,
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

    /// Starts a device login; returns the device code and the request, `None` while too many are
    /// pending.
    pub fn start(&self, client: String, access: LoginAccess) -> Option<(String, Device)> {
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
    #[must_use]
    pub fn decide(&self, user_code: &str, user: Uuid, approve: bool) -> bool {
        let wanted = normalize_user_code(user_code);
        let mut pending = self.lock();
        let now = clock::now();
        let Some(p) = pending.values_mut().find(|p| {
            normalize_user_code(&p.device.user_code) == wanted
                && p.device.expires_at > now
                && p.device.status == DeviceStatus::Pending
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

    /// What the device with this code finds; an approval or denial is handed out once.
    pub fn poll(&self, device_code: &str) -> Poll {
        let hash = hash_token(device_code);
        let mut pending = self.lock();
        let now = clock::now();
        let Some(p) = pending.get_mut(&hash) else {
            return Poll::Expired;
        };
        if p.device.expires_at <= now {
            pending.remove(&hash);
            return Poll::Expired;
        }
        match (p.device.status, p.user) {
            (DeviceStatus::Approved, Some(user)) => {
                let client = p.device.client.clone();
                let access = p.device.access;
                pending.remove(&hash);
                Poll::Approved {
                    user,
                    client,
                    access,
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
            .start("opngw cli".into(), LoginAccess::Account)
            .unwrap();
        assert_eq!(device.user_code.len(), 9);
        assert!(matches!(devices.poll(&code), Poll::Pending));
        assert!(matches!(devices.poll(&code), Poll::SlowDown));
        let typed = device.user_code.to_lowercase().replace('-', " ");
        let found = devices.find(&typed).unwrap();
        assert_eq!(found.client, "opngw cli");
        assert_eq!(found.access, LoginAccess::Account);
        let user = Uuid::now_v7();
        assert!(devices.decide(&typed, user, true));
        assert!(!devices.decide(&typed, user, false), "decided once");
        assert!(matches!(
            devices.poll(&code),
            Poll::Approved { user: u, access: LoginAccess::Account, .. } if u == user
        ));
        assert!(
            matches!(devices.poll(&code), Poll::Expired),
            "collected once"
        );
        assert!(matches!(devices.poll("unknown"), Poll::Expired));

        let (code, device) = devices
            .start("docker".into(), LoginAccess::Registry)
            .unwrap();
        assert!(devices.decide(&device.user_code, user, false));
        assert!(matches!(devices.poll(&code), Poll::Denied));
    }

    #[test]
    fn labels_are_printable_and_short() {
        assert_eq!(label(None, "docker"), "docker");
        assert_eq!(label(Some("  "), "docker"), "docker");
        assert_eq!(label(Some("opngw\ncli"), "x"), "opngwcli");
        assert_eq!(label(Some(&"a".repeat(200)), "x").len(), 100);
    }
}
