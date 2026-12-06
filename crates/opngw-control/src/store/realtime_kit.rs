//! Meetings like `RealtimeKit` (ADR-0156): meetings, presets and participants of a realtime app.

use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use super::StoreResult;
use super::sqlite::append_audit;
use crate::audit::AuditEntry;
use crate::clock;
use crate::store::db::Db;

/// A meeting (`RealtimeKit`'s shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Meeting {
    pub id: String,
    pub app_id: String,
    #[serde(skip)]
    pub tenant_id: String,
    pub title: String,
    /// `ACTIVE` or `INACTIVE`.
    pub status: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    pub record_on_start: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// A preset: a role with permissions (JSON object).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Preset {
    pub id: String,
    pub app_id: String,
    #[serde(skip)]
    pub tenant_id: String,
    pub name: String,
    /// `{can_produce_audio, can_produce_video, can_produce_screenshare, can_send_chat, can_kick,
    /// can_record, can_end_meeting, waiting_room}` as JSON text.
    #[serde(skip)]
    pub permissions: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A participant of a meeting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Participant {
    pub id: String,
    pub meeting_id: String,
    #[serde(skip)]
    pub tenant_id: String,
    pub name: String,
    pub picture: Option<String>,
    pub preset_name: String,
    pub custom_participant_id: String,
    #[serde(skip)]
    pub token_version: i64,
    pub created_at: String,
}

const MEETING: &str =
    "id, app_id, tenant_id, title, status, record_on_start, created_at, updated_at";
const PRESET: &str = "id, app_id, tenant_id, name, permissions, created_at, updated_at";
const PARTICIPANT: &str = "id, meeting_id, tenant_id, name, picture, preset_name, \
     custom_participant_id, token_version, created_at";

/// The presets every app starts with (`RealtimeKit`'s defaults).
pub const DEFAULT_PRESETS: &[(&str, &str)] = &[
    (
        "group_call_host",
        r#"{"can_produce_audio":true,"can_produce_video":true,"can_produce_screenshare":true,"can_send_chat":true,"can_kick":true,"can_record":true,"can_end_meeting":true,"waiting_room":"skip"}"#,
    ),
    (
        "group_call_participant",
        r#"{"can_produce_audio":true,"can_produce_video":true,"can_produce_screenshare":true,"can_send_chat":true,"can_kick":false,"can_record":false,"can_end_meeting":false,"waiting_room":"skip"}"#,
    ),
    (
        "webinar_viewer",
        r#"{"can_produce_audio":false,"can_produce_video":false,"can_produce_screenshare":false,"can_send_chat":true,"can_kick":false,"can_record":false,"can_end_meeting":false,"waiting_room":"skip"}"#,
    ),
];

/// Creates the default presets of an app unless it has presets.
pub(super) async fn ensure_presets(pool: &Db, app: Uuid, tenant: Uuid) -> StoreResult<()> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM realtime_presets WHERE app_id = ?")
        .bind(app.to_string())
        .fetch_one(pool)
        .await?;
    if n > 0 {
        return Ok(());
    }
    let now = clock::format(clock::now());
    let mut tx = pool.begin_write().await?;
    for (name, permissions) in DEFAULT_PRESETS {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO realtime_presets ({PRESET}) VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (app_id, name) DO NOTHING"
        )))
        .bind(Uuid::now_v7().to_string())
        .bind(app.to_string())
        .bind(tenant.to_string())
        .bind(*name)
        .bind(*permissions)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub(super) async fn meetings(
    pool: &Db,
    app: Uuid,
    offset: i64,
    limit: i64,
) -> StoreResult<(Vec<Meeting>, i64)> {
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {MEETING} FROM realtime_meetings WHERE app_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    )))
    .bind(app.to_string())
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM realtime_meetings WHERE app_id = ?")
        .bind(app.to_string())
        .fetch_one(pool)
        .await?;
    Ok((rows, total))
}

pub(super) async fn meeting(pool: &Db, id: &str) -> StoreResult<Option<Meeting>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {MEETING} FROM realtime_meetings WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// Stores a new or changed meeting.
pub(super) async fn put_meeting(pool: &Db, m: &Meeting, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO realtime_meetings ({MEETING}) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (id) DO UPDATE SET title = excluded.title, status = excluded.status, \
         record_on_start = excluded.record_on_start, updated_at = excluded.updated_at"
    )))
    .bind(&m.id)
    .bind(&m.app_id)
    .bind(&m.tenant_id)
    .bind(&m.title)
    .bind(&m.status)
    .bind(i64::from(m.record_on_start))
    .bind(&m.created_at)
    .bind(&m.updated_at)
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn presets(pool: &Db, app: Uuid) -> StoreResult<Vec<Preset>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PRESET} FROM realtime_presets WHERE app_id = ? ORDER BY name"
    )))
    .bind(app.to_string())
    .fetch_all(pool)
    .await?)
}

/// Stores a new or changed preset (by app and name).
pub(super) async fn put_preset(pool: &Db, p: &Preset, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO realtime_presets ({PRESET}) VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (app_id, name) DO UPDATE SET permissions = excluded.permissions, \
         updated_at = excluded.updated_at"
    )))
    .bind(&p.id)
    .bind(&p.app_id)
    .bind(&p.tenant_id)
    .bind(&p.name)
    .bind(&p.permissions)
    .bind(&p.created_at)
    .bind(&p.updated_at)
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Deletes a preset; `false` if there was none.
pub(super) async fn delete_preset(
    pool: &Db,
    app: Uuid,
    id: &str,
    audit: AuditEntry,
) -> StoreResult<bool> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query("DELETE FROM realtime_presets WHERE app_id = ? AND id = ?")
        .bind(app.to_string())
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n > 0 {
        append_audit(&mut tx, audit).await?;
    }
    tx.commit().await?;
    Ok(n > 0)
}

pub(super) async fn participants(
    pool: &Db,
    meeting: &str,
    offset: i64,
    limit: i64,
) -> StoreResult<(Vec<Participant>, i64)> {
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PARTICIPANT} FROM realtime_participants WHERE meeting_id = ? \
         ORDER BY created_at, id LIMIT ? OFFSET ?"
    )))
    .bind(meeting)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM realtime_participants WHERE meeting_id = ?")
            .bind(meeting)
            .fetch_one(pool)
            .await?;
    Ok((rows, total))
}

pub(super) async fn participant(pool: &Db, id: &str) -> StoreResult<Option<Participant>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PARTICIPANT} FROM realtime_participants WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

pub(super) async fn add_participant(pool: &Db, p: &Participant) -> StoreResult<()> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO realtime_participants ({PARTICIPANT}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(&p.id)
    .bind(&p.meeting_id)
    .bind(&p.tenant_id)
    .bind(&p.name)
    .bind(&p.picture)
    .bind(&p.preset_name)
    .bind(&p.custom_participant_id)
    .bind(p.token_version)
    .bind(&p.created_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// The next token version of a participant (older tokens end).
pub(super) async fn bump_token(pool: &Db, id: &str) -> StoreResult<Option<i64>> {
    sqlx::query("UPDATE realtime_participants SET token_version = token_version + 1 WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(
        sqlx::query_scalar("SELECT token_version FROM realtime_participants WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

/// Deletes a participant; `false` if there was none.
pub(super) async fn delete_participant(pool: &Db, id: &str) -> StoreResult<bool> {
    Ok(
        sqlx::query("DELETE FROM realtime_participants WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected()
            > 0,
    )
}
