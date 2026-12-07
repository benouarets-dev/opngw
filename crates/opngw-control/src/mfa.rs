//! Operator MFA through the mobile apps (ADR-0163 §4-5): who must approve sign-ins in the app,
//! the numbers of a challenge and what the app is told about the sign-in.

use axum::http::{HeaderMap, header};

use crate::domain::{OrgMembership, OrgRole, User};

/// How long the app may answer a challenge.
pub const CHALLENGE_TTL: time::Duration = time::Duration::minutes(2);
/// How long a same-device handoff code is valid.
pub const HANDOFF_TTL: time::Duration = time::Duration::minutes(2);
/// Challenges per account in [`RATE_WINDOW`] at most.
pub const RATE_LIMIT: i64 = 5;
/// The window of [`RATE_LIMIT`].
pub const RATE_WINDOW: time::Duration = time::Duration::minutes(10);
/// The app lists challenges of this period.
pub const LIST_WINDOW: time::Duration = time::Duration::hours(24);

/// Break-glass on the host (`opngw-control mfa reset <email>`): ends every app session, pairing
/// and open sign-in request of the account with that e-mail address, so it signs in with its
/// passkey again and connects a new phone. Audited as `mfa.reset` by the host. `None` when no
/// account has the address; otherwise the account and the number of app sessions ended.
///
/// # Errors
///
/// Fails if the store cannot be read or written.
pub async fn reset<S>(
    store: &S,
    email: &str,
) -> crate::store::StoreResult<Option<(uuid::Uuid, u64)>>
where
    S: crate::store::Store + crate::store::MfaStore + ?Sized,
{
    let Some(user) = store
        .user_by_email(&email.trim().to_ascii_lowercase())
        .await?
    else {
        return Ok(None);
    };
    let audit = crate::audit::AuditEntry::new(None, "mfa.reset", format!("user:{}", user.id))
        .before(serde_json::json!({ "actor": "host" }));
    let ended = store.reset_mfa(user.id, audit).await?;
    Ok(Some((user.id, ended)))
}

/// Whether an account must have an app for sign-in approval: platform and super admins, and owners
/// and admins of any organization.
#[must_use]
pub fn required(user: &User, orgs: &[OrgMembership]) -> bool {
    user.platform_admin
        || user.super_admin
        || orgs
            .iter()
            .any(|m| matches!(m.role, OrgRole::Owner | OrgRole::Admin))
}

/// The browser's number (10-99) and the three numbers the app offers: it and two other distinct
/// ones, in random order.
#[must_use]
pub fn numbers() -> (i64, Vec<i64>) {
    crate::apps::number_choice()
}

/// What the app shows about the sign-in: browser, operating system and address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientInfo {
    /// e.g. `Safari`.
    pub browser: Option<String>,
    /// e.g. `macOS`.
    pub os: Option<String>,
    /// The client's address.
    pub ip: Option<String>,
}

impl ClientInfo {
    /// From the sign-in request: `User-Agent` and the last `X-Forwarded-For` entry (the console
    /// proxy and the gateway append the peer).
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let ip = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .and_then(|v| v.parse::<std::net::IpAddr>().ok())
            .map(|ip| ip.to_string());
        Self {
            browser: browser(agent).map(str::to_owned),
            os: os(agent).map(str::to_owned),
            ip,
        }
    }
}

/// The browser named in a `User-Agent` (order matters: Edge and Opera also say Chrome).
fn browser(agent: &str) -> Option<&'static str> {
    [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(marker, _)| agent.contains(marker))
    .map(|(_, name)| name)
}

/// The operating system named in a `User-Agent`.
fn os(agent: &str) -> Option<&'static str> {
    [
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Android", "Android"),
        ("Mac OS X", "macOS"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find(|(marker, _)| agent.contains(marker))
    .map(|(_, name)| name)
}

/// Starts the sign-in request's Live Activity on the person's devices that registered a
/// push-to-start token: once per challenge (ADR-0163 addendum "Live Activity").
pub async fn start_live_activities(
    mfa: &dyn crate::store::MfaStore,
    push: &crate::apps::Push,
    user: uuid::Uuid,
    challenge: uuid::Uuid,
    surface: &str,
    host: &str,
    expires_at: time::OffsetDateTime,
) {
    let targets = match mfa.live_start_targets(user).await {
        Ok(targets) if !targets.is_empty() => targets,
        Ok(_) => return,
        Err(err) => {
            tracing::warn!(error = %err, "cannot read live activity targets");
            return;
        }
    };
    match mfa.mark_activity_started(challenge).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(err) => {
            tracing::warn!(error = %err, "cannot mark the live activity started");
            return;
        }
    }
    let event = crate::push::live::LiveEvent::Start {
        surface,
        host,
        expires_at,
    };
    for target in targets {
        if let Err(error) = push.live(&target, &event).await {
            tracing::warn!(login = %target.login, error, "live activity not started");
        }
    }
}

/// Ends the person's Live Activities once no request of theirs is open any more: all of them,
/// since the app links an activity to the newest open request. While another request waits, the
/// activities keep running.
pub async fn end_live_activities(
    mfa: &dyn crate::store::MfaStore,
    push: &crate::apps::Push,
    user: uuid::Uuid,
    status: crate::push::live::Outcome,
) {
    let now = crate::clock::now();
    match mfa.open_mfa_challenges(user, now).await {
        Ok(0) => {}
        Ok(_) => return,
        Err(err) => {
            tracing::warn!(error = %err, "cannot count open sign-in requests");
            return;
        }
    }
    let activities = match mfa.take_live_activities(user, now).await {
        Ok(activities) => activities,
        Err(err) => {
            tracing::warn!(error = %err, "cannot read live activities");
            return;
        }
    };
    for activity in activities {
        let event = crate::push::live::LiveEvent::End {
            status,
            expires_at: activity.expires_at,
        };
        if let Err(error) = push.live(&activity.target, &event).await {
            tracing::warn!(login = %activity.target.login, error, "live activity not ended");
        }
    }
}

/// Ends the Live Activities of requests that expired (or were answered while another one
/// waited and that one has since expired).
pub async fn sweep_live_activities(mfa: &dyn crate::store::MfaStore, push: &crate::apps::Push) {
    let users = match mfa.users_with_stale_activities(crate::clock::now()).await {
        Ok(users) => users,
        Err(err) => {
            tracing::warn!(error = %err, "cannot read stale live activities");
            return;
        }
    };
    for user in users {
        end_live_activities(mfa, push, user, crate::push::live::Outcome::Expired).await;
    }
}

/// How often expired requests' Live Activities are ended.
const LIVE_SWEEP: std::time::Duration = std::time::Duration::from_secs(15);

/// Runs [`sweep_live_activities`] until `stop` changes.
pub async fn run_live_activities(
    state: std::sync::Arc<crate::api::AppState>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        sweep_live_activities(state.apps.mfa.as_ref(), &state.apps.push).await;
        tokio::select! {
            () = tokio::time::sleep(LIVE_SWEEP) => {}
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_three_distinct_two_digit_numbers_with_the_browsers() {
        for _ in 0..200 {
            let (number, numbers) = numbers();
            assert!((10..=99).contains(&number));
            assert_eq!(numbers.len(), 3);
            assert!(numbers.contains(&number));
            assert!(numbers.iter().all(|n| (10..=99).contains(n)));
            assert!(
                numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[0] != numbers[2]
            );
        }
    }

    #[test]
    fn the_client_comes_from_the_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
                .parse()
                .unwrap(),
        );
        headers.insert("x-forwarded-for", "10.0.0.1, 203.0.113.7".parse().unwrap());
        assert_eq!(
            ClientInfo::from_headers(&headers),
            ClientInfo {
                browser: Some("Safari".into()),
                os: Some("macOS".into()),
                ip: Some("203.0.113.7".into()),
            }
        );
        assert_eq!(
            ClientInfo::from_headers(&HeaderMap::new()),
            ClientInfo::default()
        );
    }
}
