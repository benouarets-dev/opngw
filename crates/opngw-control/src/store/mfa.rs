//! Persistence of operator MFA through the mobile apps (ADR-0163 §4-5): sign-in requests answered
//! in the app, and the MFA state of the browser session waiting for them.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::Surface;

/// The MFA state of a browser session; `None` is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMfa {
    /// Waits for the app's approval of a challenge.
    Challenge,
    /// May only connect an app (a required account without one).
    Enroll,
    /// The challenge was denied: may only sign out.
    Denied,
}

impl SessionMfa {
    /// Stored and API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Challenge => "challenge",
            Self::Enroll => "enroll",
            Self::Denied => "denied",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "challenge" => Some(Self::Challenge),
            "enroll" => Some(Self::Enroll),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

/// A sign-in request answered in the app.
#[derive(Debug, Clone)]
pub struct MfaChallenge {
    /// Id.
    pub id: Uuid,
    /// The person signing in.
    pub user_id: Uuid,
    /// SHA-256 of the waiting browser session's token.
    pub session_hash: Vec<u8>,
    /// The console signed in to.
    pub surface: Surface,
    /// The number the browser shows.
    pub number: i64,
    /// The three numbers the app offers.
    pub numbers: Vec<i64>,
    /// `pending`, `approved`, `denied` or `expired` (as stored; see [`MfaChallenge::status_at`]).
    pub status: String,
    /// Browser of the sign-in.
    pub browser: Option<String>,
    /// Operating system of the sign-in.
    pub os: Option<String>,
    /// Address of the sign-in.
    pub ip: Option<String>,
    /// Location of the sign-in.
    pub location: Option<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

impl MfaChallenge {
    /// The status at `now`: a pending challenge past its expiry is `expired`.
    #[must_use]
    pub fn status_at(&self, now: OffsetDateTime) -> &str {
        if self.status == "pending" && self.expires_at <= now {
            "expired"
        } else {
            &self.status
        }
    }
}

/// An answer of the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaAnswer {
    /// The right number: the waiting session becomes complete.
    Approve,
    /// A wrong number or "deny": the waiting session may only sign out.
    Deny,
}

/// Persistence of the MFA challenges.
#[async_trait]
pub trait MfaStore: Send + Sync + std::fmt::Debug {
    /// Stores a challenge unless the person made `limit` or more since `since` (then `false`),
    /// and puts the waiting session into the `challenge` state.
    async fn create_mfa_challenge(
        &self,
        challenge: &MfaChallenge,
        limit: i64,
        since: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Stores a step-up challenge for one operation (`purpose`, e.g. `deletion`) of a session that
    /// is signed in already: like [`MfaStore::create_mfa_challenge`], but the session keeps its
    /// state (ADR-0164 addendum).
    async fn create_step_up_challenge(
        &self,
        challenge: &MfaChallenge,
        purpose: &str,
        limit: i64,
        since: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Uses an approved step-up challenge of this person and session for `purpose`, created after
    /// `since`, once; false when there is none.
    async fn use_step_up_challenge(
        &self,
        id: Uuid,
        user: Uuid,
        session_hash: &[u8],
        purpose: &str,
        since: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// A challenge by id.
    async fn mfa_challenge(&self, id: Uuid) -> StoreResult<Option<MfaChallenge>>;
    /// Challenges of a person created after `since`, newest first.
    async fn mfa_challenges(
        &self,
        user: Uuid,
        since: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<MfaChallenge>>;
    /// The newest challenge of a browser session.
    async fn session_mfa_challenge(&self, session_hash: &[u8])
    -> StoreResult<Option<MfaChallenge>>;
    /// Answers a pending challenge of `user` once and updates the waiting session in the same
    /// transaction; returns the final status (`approved`, `denied` or `expired`). An answered
    /// challenge keeps its status. `NotFound` for an unknown challenge or one of someone else.
    async fn answer_mfa_challenge(
        &self,
        id: Uuid,
        user: Uuid,
        answer: MfaAnswer,
        app_login: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<String>;
    /// Sets the MFA state of a browser session.
    async fn set_session_mfa(
        &self,
        session_hash: &[u8],
        mfa: Option<SessionMfa>,
    ) -> StoreResult<()>;
    /// Whether the person has an unexpired app session registered for `mfa_challenge`.
    async fn mfa_enrolled(&self, user: Uuid) -> StoreResult<bool>;
    /// The client kinds (`app`, `authenticator`) of the person's active app sessions registered
    /// for sign-in requests, the most recently used first, each once.
    async fn mfa_clients(&self, user: Uuid) -> StoreResult<Vec<String>>;
    /// The person's challenges created after `since`: how many, and when the oldest was.
    async fn mfa_challenge_window(
        &self,
        user: Uuid,
        since: OffsetDateTime,
    ) -> StoreResult<(i64, Option<OffsetDateTime>)>;
    /// The person's active app sessions with a push-to-start token, registered for sign-in
    /// requests through APNs or the relay.
    async fn live_start_targets(&self, user: Uuid) -> StoreResult<Vec<LiveTarget>>;
    /// Marks a challenge's Live Activity as started; `false` if it already was (one start per
    /// challenge).
    async fn mark_activity_started(&self, challenge: Uuid) -> StoreResult<bool>;
    /// Stores the activity token the app session `login` of `user` registered for a challenge;
    /// `false` if the challenge is not the person's or its activity already ended.
    async fn set_challenge_activity(
        &self,
        challenge: Uuid,
        user: Uuid,
        login: Uuid,
        token: &str,
    ) -> StoreResult<bool>;
    /// The person's challenges still waiting for an answer at `now`.
    async fn open_mfa_challenges(&self, user: Uuid, now: OffsetDateTime) -> StoreResult<i64>;
    /// Takes every running Live Activity of the person (marks them ended at `now`).
    async fn take_live_activities(
        &self,
        user: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<Vec<LiveActivity>>;
    /// People with a running Live Activity whose challenge is answered or expired at `now`.
    async fn users_with_stale_activities(&self, now: OffsetDateTime) -> StoreResult<Vec<Uuid>>;
    /// Stores a new handoff code (its hash) of a pending challenge of the browser session
    /// `session_hash`, replacing an unused one; `false` if the challenge is not that session's
    /// pending one.
    async fn set_mfa_handoff(
        &self,
        challenge: Uuid,
        session_hash: &[u8],
        handoff_hash: &[u8],
        expires_at: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Uses a challenge's handoff code once: `true` if `handoff_hash` is its unused, unexpired
    /// code at `now` (then it is used up); any attempt uses it up.
    async fn take_mfa_handoff(
        &self,
        challenge: Uuid,
        handoff_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Break-glass (`opngw-control mfa reset`): ends every app session and pairing of the person,
    /// their open sign-in requests and their browser sessions still waiting for an approval.
    /// Returns the number of app sessions ended.
    async fn reset_mfa(&self, user: Uuid, audit: AuditEntry) -> StoreResult<u64>;
}

/// A device that receives Live Activity pushes (ADR-0163 addendum "Live Activity").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveTarget {
    /// The app session.
    pub login: Uuid,
    /// `apns` or `relay`.
    pub provider: String,
    /// The push-to-start token (start) or the activity token (update, end): hex for APNs, a relay
    /// token for the relay.
    pub token: String,
    /// `sandbox` or `production` (APNs).
    pub environment: Option<String>,
    /// The app's bundle id (APNs topic `<bundle>.push-type.liveactivity`).
    pub bundle_id: Option<String>,
}

/// A running Live Activity of a challenge, taken to be ended.
#[derive(Debug, Clone)]
pub struct LiveActivity {
    /// The challenge the app registered it for.
    pub challenge: Uuid,
    /// Where it lives.
    pub target: LiveTarget,
    /// The challenge's deadline (content-state `expires_at`).
    pub expires_at: OffsetDateTime,
}

type LiveRow = (String, String, String, Option<String>, Option<String>);

fn live_target(
    (login, provider, token, environment, bundle_id): LiveRow,
) -> StoreResult<LiveTarget> {
    Ok(LiveTarget {
        login: uuid(&login)?,
        provider,
        token,
        environment,
        bundle_id,
    })
}

#[derive(FromRow)]
struct ChallengeRow {
    id: String,
    user_id: String,
    session_hash: Vec<u8>,
    surface: String,
    number: i64,
    numbers: String,
    status: String,
    browser: Option<String>,
    os: Option<String>,
    ip: Option<String>,
    location: Option<String>,
    created_at: String,
    expires_at: String,
    answered_at: Option<String>,
}

impl ChallengeRow {
    fn into_challenge(self) -> StoreResult<MfaChallenge> {
        let _ = opt_ts(self.answered_at.as_deref())?;
        Ok(MfaChallenge {
            id: uuid(&self.id)?,
            user_id: uuid(&self.user_id)?,
            session_hash: self.session_hash,
            surface: Surface::parse(&self.surface).ok_or_else(|| {
                StoreError::Corrupt(format!("challenge surface {:?}", self.surface))
            })?,
            number: self.number,
            numbers: serde_json::from_str(&self.numbers)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            status: self.status,
            browser: self.browser,
            os: self.os,
            ip: self.ip,
            location: self.location,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, user_id, session_hash, surface, number, numbers, status, browser, os, ip, location, \
         created_at, expires_at, answered_at"
    };
}

#[async_trait]
impl MfaStore for SqliteStore {
    async fn create_mfa_challenge(
        &self,
        challenge: &MfaChallenge,
        limit: i64,
        since: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let recent: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mfa_challenges WHERE user_id = ? AND created_at > ?",
        )
        .bind(challenge.user_id.to_string())
        .bind(clock::format(since))
        .fetch_one(&mut *tx)
        .await?;
        if recent >= limit {
            return Ok(false);
        }
        // Earlier pending challenges of the same session are superseded.
        sqlx::query(
            "UPDATE mfa_challenges SET status = 'expired' WHERE session_hash = ? \
             AND status = 'pending'",
        )
        .bind(&challenge.session_hash)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO mfa_challenges (id, user_id, session_hash, surface, number, numbers, \
             status, browser, os, ip, location, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)",
        )
        .bind(challenge.id.to_string())
        .bind(challenge.user_id.to_string())
        .bind(&challenge.session_hash)
        .bind(challenge.surface.as_str())
        .bind(challenge.number)
        .bind(
            serde_json::to_string(&challenge.numbers)
                .map_err(|e| StoreError::Invalid(e.to_string()))?,
        )
        .bind(challenge.browser.as_deref())
        .bind(challenge.os.as_deref())
        .bind(challenge.ip.as_deref())
        .bind(challenge.location.as_deref())
        .bind(clock::format(challenge.created_at))
        .bind(clock::format(challenge.expires_at))
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE sessions SET mfa = 'challenge' WHERE token_hash = ?")
            .bind(&challenge.session_hash)
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn create_step_up_challenge(
        &self,
        challenge: &MfaChallenge,
        purpose: &str,
        limit: i64,
        since: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let recent: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mfa_challenges WHERE user_id = ? AND created_at > ?",
        )
        .bind(challenge.user_id.to_string())
        .bind(clock::format(since))
        .fetch_one(&mut *tx)
        .await?;
        if recent >= limit {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO mfa_challenges (id, user_id, session_hash, surface, number, numbers, \
             status, browser, os, ip, location, created_at, expires_at, purpose) \
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(challenge.id.to_string())
        .bind(challenge.user_id.to_string())
        .bind(&challenge.session_hash)
        .bind(challenge.surface.as_str())
        .bind(challenge.number)
        .bind(
            serde_json::to_string(&challenge.numbers)
                .map_err(|e| StoreError::Invalid(e.to_string()))?,
        )
        .bind(challenge.browser.as_deref())
        .bind(challenge.os.as_deref())
        .bind(challenge.ip.as_deref())
        .bind(challenge.location.as_deref())
        .bind(clock::format(challenge.created_at))
        .bind(clock::format(challenge.expires_at))
        .bind(purpose)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn use_step_up_challenge(
        &self,
        id: Uuid,
        user: Uuid,
        session_hash: &[u8],
        purpose: &str,
        since: OffsetDateTime,
    ) -> StoreResult<bool> {
        let taken = sqlx::query(
            "UPDATE mfa_challenges SET used_at = ? WHERE id = ? AND user_id = ? \
             AND session_hash = ? AND purpose = ? AND status = 'approved' AND used_at IS NULL \
             AND created_at > ?",
        )
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .bind(user.to_string())
        .bind(session_hash)
        .bind(purpose)
        .bind(clock::format(since))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(taken == 1)
    }

    async fn mfa_challenge(&self, id: Uuid) -> StoreResult<Option<MfaChallenge>> {
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM mfa_challenges WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ChallengeRow::into_challenge).transpose()
    }

    async fn mfa_challenges(
        &self,
        user: Uuid,
        since: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<MfaChallenge>> {
        let rows: Vec<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM mfa_challenges WHERE user_id = ? AND created_at > ? \
             ORDER BY created_at DESC, id DESC LIMIT ?"
        ))
        .bind(user.to_string())
        .bind(clock::format(since))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ChallengeRow::into_challenge).collect()
    }

    async fn session_mfa_challenge(
        &self,
        session_hash: &[u8],
    ) -> StoreResult<Option<MfaChallenge>> {
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM mfa_challenges WHERE session_hash = ? ORDER BY created_at DESC, id DESC LIMIT 1"
        ))
        .bind(session_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(ChallengeRow::into_challenge).transpose()
    }

    async fn answer_mfa_challenge(
        &self,
        id: Uuid,
        user: Uuid,
        answer: MfaAnswer,
        app_login: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<String> {
        let now = clock::now();
        let mut tx = self.pool.begin_write().await?;
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM mfa_challenges WHERE id = ? AND user_id = ?"
        ))
        .bind(id.to_string())
        .bind(user.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let challenge = row.ok_or(StoreError::NotFound)?.into_challenge()?;
        let status = challenge.status_at(now).to_owned();
        if status != "pending" {
            if status == "expired" && challenge.status == "pending" {
                sqlx::query("UPDATE mfa_challenges SET status = 'expired' WHERE id = ?")
                    .bind(id.to_string())
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            return Ok(status);
        }
        let (status, session) = match answer {
            MfaAnswer::Approve => ("approved", None),
            MfaAnswer::Deny => ("denied", Some("denied")),
        };
        sqlx::query(
            "UPDATE mfa_challenges SET status = ?, answered_at = ?, answered_by = ? WHERE id = ?",
        )
        .bind(status)
        .bind(clock::format(now))
        .bind(app_login.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        // Only a session still waiting for this challenge changes.
        sqlx::query("UPDATE sessions SET mfa = ? WHERE token_hash = ? AND mfa = 'challenge'")
            .bind(session)
            .bind(&challenge.session_hash)
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(status.to_owned())
    }

    async fn set_session_mfa(
        &self,
        session_hash: &[u8],
        mfa: Option<SessionMfa>,
    ) -> StoreResult<()> {
        sqlx::query("UPDATE sessions SET mfa = ? WHERE token_hash = ?")
            .bind(mfa.map(SessionMfa::as_str))
            .bind(session_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn mfa_challenge_window(
        &self,
        user: Uuid,
        since: OffsetDateTime,
    ) -> StoreResult<(i64, Option<OffsetDateTime>)> {
        let (count, oldest): (i64, Option<String>) = sqlx::query_as(
            "SELECT COUNT(*), MIN(created_at) FROM mfa_challenges WHERE user_id = ? AND created_at > ?",
        )
        .bind(user.to_string())
        .bind(clock::format(since))
        .fetch_one(&self.pool)
        .await?;
        Ok((count, opt_ts(oldest.as_deref())?))
    }

    async fn live_start_targets(&self, user: Uuid) -> StoreResult<Vec<LiveTarget>> {
        let rows: Vec<LiveRow> = sqlx::query_as(
            "SELECT id, push_provider, live_activity_token, push_environment, push_bundle_id \
             FROM app_logins WHERE user_id = ? AND status = 'active' AND expires_at > ? \
             AND live_activity_token IS NOT NULL AND push_provider IN ('apns', 'relay') \
             AND push_events LIKE '%\"mfa_challenge\"%'",
        )
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(live_target).collect()
    }

    async fn set_mfa_handoff(
        &self,
        challenge: Uuid,
        session_hash: &[u8],
        handoff_hash: &[u8],
        expires_at: OffsetDateTime,
    ) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE mfa_challenges SET handoff_hash = ?, handoff_expires_at = ?, \
             handoff_used_at = NULL WHERE id = ? AND session_hash = ? AND status = 'pending' \
             AND expires_at > ?",
        )
        .bind(handoff_hash)
        .bind(clock::format(expires_at))
        .bind(challenge.to_string())
        .bind(session_hash)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    async fn take_mfa_handoff(
        &self,
        challenge: Uuid,
        handoff_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let row: Option<(Option<Vec<u8>>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT handoff_hash, handoff_expires_at, handoff_used_at FROM mfa_challenges \
             WHERE id = ?",
        )
        .bind(challenge.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((Some(stored), Some(expires_at), None)) = row else {
            return Ok(false);
        };
        sqlx::query("UPDATE mfa_challenges SET handoff_used_at = ? WHERE id = ?")
            .bind(clock::format(now))
            .bind(challenge.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        // Hashes of random codes: comparing them reveals nothing about a code.
        let same = stored == handoff_hash;
        Ok(same && ts(&expires_at)? > now)
    }

    async fn mark_activity_started(&self, challenge: Uuid) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE mfa_challenges SET activity_started_at = ? \
             WHERE id = ? AND activity_started_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(challenge.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    async fn set_challenge_activity(
        &self,
        challenge: Uuid,
        user: Uuid,
        login: Uuid,
        token: &str,
    ) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE mfa_challenges SET activity_token = ?, activity_login_id = ? \
             WHERE id = ? AND user_id = ? AND activity_ended_at IS NULL",
        )
        .bind(token)
        .bind(login.to_string())
        .bind(challenge.to_string())
        .bind(user.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    async fn open_mfa_challenges(&self, user: Uuid, now: OffsetDateTime) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM mfa_challenges WHERE user_id = ? AND status = 'pending' \
             AND expires_at > ?",
        )
        .bind(user.to_string())
        .bind(clock::format(now))
        .fetch_one(&self.pool)
        .await?)
    }

    async fn take_live_activities(
        &self,
        user: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<Vec<LiveActivity>> {
        let mut tx = self.pool.begin_write().await?;
        let rows: Vec<(
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            String,
        )> = sqlx::query_as(
            "SELECT c.id, l.id, l.push_provider, c.activity_token, l.push_environment, \
                 l.push_bundle_id, c.expires_at FROM mfa_challenges c \
                 JOIN app_logins l ON l.id = c.activity_login_id \
                 WHERE c.user_id = ? AND c.activity_token IS NOT NULL \
                 AND c.activity_ended_at IS NULL AND l.push_provider IN ('apns', 'relay')",
        )
        .bind(user.to_string())
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE mfa_challenges SET activity_ended_at = ? WHERE user_id = ? \
             AND activity_token IS NOT NULL AND activity_ended_at IS NULL",
        )
        .bind(clock::format(now))
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(
                |(challenge, login, provider, token, environment, bundle_id, expires_at)| {
                    Ok(LiveActivity {
                        challenge: uuid(&challenge)?,
                        target: live_target((login, provider, token, environment, bundle_id))?,
                        expires_at: ts(&expires_at)?,
                    })
                },
            )
            .collect()
    }

    async fn users_with_stale_activities(&self, now: OffsetDateTime) -> StoreResult<Vec<Uuid>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT user_id FROM mfa_challenges WHERE activity_token IS NOT NULL \
             AND activity_ended_at IS NULL AND (status <> 'pending' OR expires_at <= ?)",
        )
        .bind(clock::format(now))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|id| uuid(id)).collect()
    }

    async fn mfa_clients(&self, user: Uuid) -> StoreResult<Vec<String>> {
        let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT client, push_events, last_used_at, created_at FROM app_logins \
             WHERE user_id = ? AND expires_at > ? AND push_events <> '[]' AND status = 'active'",
        )
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        let mut registrations = Vec::new();
        for (client, events, last_used, created) in rows {
            let registered = serde_json::from_str::<Vec<String>>(&events)
                .is_ok_and(|events| events.iter().any(|e| e == "mfa_challenge"));
            if registered {
                registrations.push((ts(last_used.as_deref().unwrap_or(&created))?, client));
            }
        }
        registrations.sort_by_key(|r| std::cmp::Reverse(r.0));
        let mut clients: Vec<String> = Vec::new();
        for (_, client) in registrations {
            if !clients.contains(&client) {
                clients.push(client);
            }
        }
        Ok(clients)
    }

    async fn mfa_enrolled(&self, user: Uuid) -> StoreResult<bool> {
        let lists: Vec<String> = sqlx::query_scalar(
            "SELECT push_events FROM app_logins WHERE user_id = ? AND expires_at > ? \
             AND push_events <> '[]' AND status = 'active'",
        )
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        Ok(lists.iter().any(|list| {
            serde_json::from_str::<Vec<String>>(list)
                .is_ok_and(|events| events.iter().any(|e| e == "mfa_challenge"))
        }))
    }

    async fn reset_mfa(&self, user: Uuid, audit: AuditEntry) -> StoreResult<u64> {
        let user = user.to_string();
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM app_pairings WHERE user_id = ?")
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM mfa_challenges WHERE user_id = ?")
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND mfa IS NOT NULL")
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        let ended = sqlx::query("DELETE FROM app_logins WHERE user_id = ?")
            .bind(&user)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        append_audit(
            &mut tx,
            audit.after(serde_json::json!({ "app_sessions": ended })),
        )
        .await?;
        tx.commit().await?;
        Ok(ended)
    }
}
