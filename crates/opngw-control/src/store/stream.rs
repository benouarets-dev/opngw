//! Stream's tables (ADR-0131 §4–§7, migrations 0145–0149): videos, unfinished uploads, signing
//! keys, transcoding jobs, watermarks and the tenant's webhook.

use serde_json::{Map, Value};
use sqlx::SqlitePool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::append_audit;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::stream::Video;

/// Access to Stream's tables (from [`super::StorageStore::stream`]).
#[derive(Debug, Clone)]
pub struct StreamDb {
    pool: SqlitePool,
}

/// Filters of the video list (Cloudflare's).
#[derive(Debug, Default, Clone)]
pub struct VideoFilter {
    pub status: Option<String>,
    pub creator: Option<String>,
    pub search: Option<String>,
    /// Created at or after.
    pub after: Option<OffsetDateTime>,
    /// Created before.
    pub before: Option<OffsetDateTime>,
    pub asc: bool,
    pub limit: i64,
}

/// An unfinished upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub id: String,
    pub video_uid: String,
    pub tenant: Uuid,
    /// `tus` or `post` (a direct creator upload).
    pub kind: String,
    pub length: Option<i64>,
    pub received: i64,
    pub chunk: Option<i64>,
    pub s3_upload: Option<String>,
    pub parts: Vec<(u32, String)>,
    pub expires_at: OffsetDateTime,
}

/// A signing key (without its private part).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub id: String,
    pub tenant: Uuid,
    pub managed: bool,
    pub n: String,
    pub e: String,
    pub created_at: OffsetDateTime,
}

/// A transcoding job.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    pub id: String,
    pub tenant: Uuid,
    pub video_uid: Option<String>,
    pub kind: String,
    pub state: String,
    pub input: Value,
    pub token_hash: String,
    pub runner: Option<String>,
    pub attempts: i64,
    pub error: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
}

/// A watermark profile.
#[derive(Debug, Clone, PartialEq)]
pub struct Watermark {
    pub uid: String,
    pub tenant: Uuid,
    pub name: String,
    pub size: i64,
    pub width: i64,
    pub height: i64,
    pub opacity: f64,
    pub padding: f64,
    pub scale: f64,
    pub position: String,
    pub downloaded_from: Option<String>,
    pub created_at: OffsetDateTime,
}

/// The tenant's webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    pub tenant: Uuid,
    pub url: String,
    pub sealed_secret: Vec<u8>,
    pub last_status: Option<i64>,
    pub last_error: Option<String>,
    pub modified_at: OffsetDateTime,
}

const VIDEO_COLUMNS: &str = "uid, tenant_id, state, pct_complete, error_code, error_text, meta, \
    creator, size, duration, input_width, input_height, require_signed_urls, allowed_origins, \
    thumbnail_pct, max_duration_seconds, max_size_bytes, scheduled_deletion, upload_expiry, \
    source_url, clipped_from, clip_start, clip_end, watermark, renditions, download_state, \
    ready_at, uploaded_at, created_at, modified_at";

fn time_of(text: Option<String>) -> StoreResult<Option<OffsetDateTime>> {
    text.map(|t| clock::parse(&t).map_err(|e| StoreError::Corrupt(e.to_string())))
        .transpose()
}

fn uuid_of(text: &str) -> StoreResult<Uuid> {
    Uuid::parse_str(text).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn video_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<Video> {
    use sqlx::Row;
    let get_s = |c: &str| -> StoreResult<Option<String>> { Ok(row.try_get(c)?) };
    let meta: String = row.try_get("meta")?;
    let origins: String = row.try_get("allowed_origins")?;
    let renditions: String = row.try_get("renditions")?;
    let clip_start: Option<f64> = row.try_get("clip_start")?;
    let clip_end: Option<f64> = row.try_get("clip_end")?;
    let tenant: String = row.try_get("tenant_id")?;
    Ok(Video {
        uid: row.try_get("uid")?,
        tenant: uuid_of(&tenant)?,
        state: row.try_get("state")?,
        pct_complete: row.try_get("pct_complete")?,
        error_code: get_s("error_code")?,
        error_text: get_s("error_text")?,
        meta: serde_json::from_str::<Map<String, Value>>(&meta).unwrap_or_default(),
        creator: get_s("creator")?,
        size: row.try_get("size")?,
        duration: row.try_get("duration")?,
        width: row.try_get("input_width")?,
        height: row.try_get("input_height")?,
        require_signed_urls: row.try_get("require_signed_urls")?,
        allowed_origins: serde_json::from_str(&origins).unwrap_or_default(),
        thumbnail_pct: row.try_get("thumbnail_pct")?,
        max_duration_seconds: row.try_get("max_duration_seconds")?,
        max_size_bytes: row.try_get("max_size_bytes")?,
        scheduled_deletion: time_of(get_s("scheduled_deletion")?)?,
        upload_expiry: time_of(get_s("upload_expiry")?)?,
        source_url: get_s("source_url")?,
        clipped_from: get_s("clipped_from")?,
        clip: clip_start.zip(clip_end),
        watermark: get_s("watermark")?,
        renditions: serde_json::from_str(&renditions).unwrap_or_default(),
        download: get_s("download_state")?,
        ready_at: time_of(get_s("ready_at")?)?,
        uploaded_at: time_of(get_s("uploaded_at")?)?,
        created_at: time_of(get_s("created_at")?)?.unwrap_or_else(clock::now),
        modified_at: time_of(get_s("modified_at")?)?.unwrap_or_else(clock::now),
    })
}

fn upload_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<Upload> {
    use sqlx::Row;
    let tenant: String = row.try_get("tenant_id")?;
    let parts: String = row.try_get("parts")?;
    let expires: String = row.try_get("expires_at")?;
    Ok(Upload {
        id: row.try_get("id")?,
        video_uid: row.try_get("video_uid")?,
        tenant: uuid_of(&tenant)?,
        kind: row.try_get("kind")?,
        length: row.try_get("length")?,
        received: row.try_get("received")?,
        chunk: row.try_get("chunk")?,
        s3_upload: row.try_get("s3_upload")?,
        parts: serde_json::from_str(&parts).unwrap_or_default(),
        expires_at: time_of(Some(expires))?.unwrap_or_else(clock::now),
    })
}

fn job_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<Job> {
    use sqlx::Row;
    let tenant: String = row.try_get("tenant_id")?;
    let input: String = row.try_get("input")?;
    Ok(Job {
        id: row.try_get("id")?,
        tenant: uuid_of(&tenant)?,
        video_uid: row.try_get("video_uid")?,
        kind: row.try_get("kind")?,
        state: row.try_get("state")?,
        input: serde_json::from_str(&input).unwrap_or(Value::Null),
        token_hash: row.try_get("token_hash")?,
        runner: row.try_get("runner_id")?,
        attempts: row.try_get("attempts")?,
        error: row.try_get("error")?,
        created_at: time_of(row.try_get("created_at")?)?.unwrap_or_else(clock::now),
        started_at: time_of(row.try_get("started_at")?)?,
    })
}

fn watermark_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<Watermark> {
    use sqlx::Row;
    let tenant: String = row.try_get("tenant_id")?;
    Ok(Watermark {
        uid: row.try_get("uid")?,
        tenant: uuid_of(&tenant)?,
        name: row.try_get("name")?,
        size: row.try_get("size")?,
        width: row.try_get("width")?,
        height: row.try_get("height")?,
        opacity: row.try_get("opacity")?,
        padding: row.try_get("padding")?,
        scale: row.try_get("scale")?,
        position: row.try_get("position")?,
        downloaded_from: row.try_get("downloaded_from")?,
        created_at: time_of(row.try_get("created_at")?)?.unwrap_or_else(clock::now),
    })
}

#[allow(clippy::missing_errors_doc)] // every method fails only when the database does
impl StreamDb {
    pub(super) const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Whether the tenant's Stream bucket exists.
    pub async fn bucket_exists(&self, name: &str) -> StoreResult<bool> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM storage_buckets WHERE name = ?")
            .bind(name)
            .fetch_one(&self.pool)
            .await?;
        Ok(n > 0)
    }

    // ------------------------------------------------------------------------------- videos

    /// Stores a video (insert or replace all fields).
    pub async fn put_video(&self, video: &Video, audit: Option<AuditEntry>) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let fmt = |t: Option<OffsetDateTime>| t.map(clock::format);
        // An upsert, not INSERT OR REPLACE: a replace deletes the row first, and its uploads and
        // jobs with it (ON DELETE CASCADE).
        let updates = VIDEO_COLUMNS
            .split(',')
            .map(str::trim)
            .filter(|c| *c != "uid")
            .map(|c| format!("{c} = excluded.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO stream_videos ({VIDEO_COLUMNS}) VALUES \
             (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (uid) DO UPDATE SET {updates}"
        )))
        .bind(&video.uid)
        .bind(video.tenant.to_string())
        .bind(&video.state)
        .bind(video.pct_complete)
        .bind(&video.error_code)
        .bind(&video.error_text)
        .bind(Value::Object(video.meta.clone()).to_string())
        .bind(&video.creator)
        .bind(video.size)
        .bind(video.duration)
        .bind(video.width)
        .bind(video.height)
        .bind(video.require_signed_urls)
        .bind(serde_json::to_string(&video.allowed_origins).unwrap_or_else(|_| "[]".into()))
        .bind(video.thumbnail_pct)
        .bind(video.max_duration_seconds)
        .bind(video.max_size_bytes)
        .bind(fmt(video.scheduled_deletion))
        .bind(fmt(video.upload_expiry))
        .bind(&video.source_url)
        .bind(&video.clipped_from)
        .bind(video.clip.map(|c| c.0))
        .bind(video.clip.map(|c| c.1))
        .bind(&video.watermark)
        .bind(serde_json::to_string(&video.renditions).unwrap_or_else(|_| "[]".into()))
        .bind(&video.download)
        .bind(fmt(video.ready_at))
        .bind(fmt(video.uploaded_at))
        .bind(clock::format(video.created_at))
        .bind(clock::format(video.modified_at))
        .execute(&mut *tx)
        .await?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// A video by its uid (any tenant).
    pub async fn video(&self, uid: &str) -> StoreResult<Option<Video>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VIDEO_COLUMNS} FROM stream_videos WHERE uid = ?"
        )))
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(video_row).transpose()
    }

    /// A video of a tenant.
    pub async fn tenant_video(&self, tenant: Uuid, uid: &str) -> StoreResult<Option<Video>> {
        Ok(self.video(uid).await?.filter(|v| v.tenant == tenant))
    }

    /// Videos of a tenant (newest first unless `asc`) and how many match.
    pub async fn videos(
        &self,
        tenant: Uuid,
        filter: &VideoFilter,
    ) -> StoreResult<(Vec<Video>, i64)> {
        let condition = "tenant_id = ?1 AND (?2 IS NULL OR state = ?2) \
            AND (?3 IS NULL OR creator = ?3) \
            AND (?4 IS NULL OR instr(lower(json_extract(meta, '$.name')), lower(?4)) > 0) \
            AND (?5 IS NULL OR created_at >= ?5) AND (?6 IS NULL OR created_at < ?6)";
        let order = if filter.asc { "ASC" } else { "DESC" };
        let list_sql = format!(
            "SELECT {VIDEO_COLUMNS} FROM stream_videos WHERE {condition} \
             ORDER BY created_at {order}, uid {order} LIMIT ?7"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(list_sql))
            .bind(tenant.to_string())
            .bind(filter.status.clone())
            .bind(filter.creator.clone())
            .bind(filter.search.clone())
            .bind(filter.after.map(clock::format))
            .bind(filter.before.map(clock::format))
            .bind(filter.limit)
            .fetch_all(&self.pool)
            .await?;
        let count_sql = format!("SELECT COUNT(*) FROM stream_videos WHERE {condition}");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql))
            .bind(tenant.to_string())
            .bind(filter.status.clone())
            .bind(filter.creator.clone())
            .bind(filter.search.clone())
            .bind(filter.after.map(clock::format))
            .bind(filter.before.map(clock::format))
            .fetch_one(&self.pool)
            .await?;
        Ok((
            rows.iter().map(video_row).collect::<StoreResult<_>>()?,
            total,
        ))
    }

    /// Removes a video (its uploads and jobs go with it).
    pub async fn delete_video(
        &self,
        tenant: Uuid,
        uid: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM stream_videos WHERE uid = ? AND tenant_id = ?")
            .bind(uid)
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Videos in `state` (all tenants), oldest first.
    pub async fn videos_in_state(&self, state: &str, limit: i64) -> StoreResult<Vec<Video>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VIDEO_COLUMNS} FROM stream_videos WHERE state = ? ORDER BY modified_at LIMIT ?"
        )))
        .bind(state)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(video_row).collect()
    }

    /// Videos whose scheduled deletion or upload expiry passed (pending uploads only).
    pub async fn expired_videos(&self, now: OffsetDateTime, limit: i64) -> StoreResult<Vec<Video>> {
        let now = clock::format(now);
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VIDEO_COLUMNS} FROM stream_videos WHERE (scheduled_deletion IS NOT NULL \
             AND scheduled_deletion < ?1) OR (state = 'pendingupload' AND upload_expiry IS NOT NULL \
             AND upload_expiry < ?1) LIMIT ?2"
        )))
        .bind(&now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(video_row).collect()
    }

    /// Videos of a tenant and their bytes.
    pub async fn usage(&self, tenant: Uuid, creator: Option<&str>) -> StoreResult<(i64, f64)> {
        let (count, seconds): (i64, Option<f64>) = sqlx::query_as(
            "SELECT COUNT(*), SUM(CASE WHEN duration > 0 THEN duration ELSE 0 END) \
             FROM stream_videos WHERE tenant_id = ? AND (?2 IS NULL OR creator = ?2)",
        )
        .bind(tenant.to_string())
        .bind(creator)
        .fetch_one(&self.pool)
        .await?;
        Ok((count, seconds.unwrap_or(0.0)))
    }

    // ------------------------------------------------------------------------------ uploads

    /// Stores an upload (insert or replace).
    pub async fn put_upload(&self, upload: &Upload) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO stream_uploads (id, video_uid, tenant_id, kind, length, \
             received, chunk, s3_upload, parts, expires_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&upload.id)
        .bind(&upload.video_uid)
        .bind(upload.tenant.to_string())
        .bind(&upload.kind)
        .bind(upload.length)
        .bind(upload.received)
        .bind(upload.chunk)
        .bind(&upload.s3_upload)
        .bind(serde_json::to_string(&upload.parts).unwrap_or_else(|_| "[]".into()))
        .bind(clock::format(upload.expires_at))
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// An upload by the digest of its secret.
    pub async fn upload(&self, id: &str) -> StoreResult<Option<Upload>> {
        let row = sqlx::query(
            "SELECT id, video_uid, tenant_id, kind, length, received, chunk, s3_upload, parts, \
             expires_at FROM stream_uploads WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(upload_row).transpose()
    }

    /// Records received bytes if nobody else did in between (`received` was `from`).
    pub async fn advance_upload(&self, upload: &Upload, from: i64) -> StoreResult<bool> {
        let changed = sqlx::query(
            "UPDATE stream_uploads SET received = ?, chunk = ?, s3_upload = ?, parts = ? \
             WHERE id = ? AND received = ?",
        )
        .bind(upload.received)
        .bind(upload.chunk)
        .bind(&upload.s3_upload)
        .bind(serde_json::to_string(&upload.parts).unwrap_or_else(|_| "[]".into()))
        .bind(&upload.id)
        .bind(from)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    /// Removes an upload.
    pub async fn delete_upload(&self, id: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM stream_uploads WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Uploads that expired.
    pub async fn expired_uploads(&self, now: OffsetDateTime) -> StoreResult<Vec<Upload>> {
        let rows = sqlx::query(
            "SELECT id, video_uid, tenant_id, kind, length, received, chunk, s3_upload, parts, \
             expires_at FROM stream_uploads WHERE expires_at < ? LIMIT 100",
        )
        .bind(clock::format(now))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(upload_row).collect()
    }

    // --------------------------------------------------------------------------------- keys

    /// Stores a key with its sealed private part.
    pub async fn create_key(
        &self,
        key: &SigningKey,
        sealed: &[u8],
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO stream_signing_keys (id, tenant_id, managed, n, e, sealed_private, \
             created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key.id)
        .bind(key.tenant.to_string())
        .bind(key.managed)
        .bind(&key.n)
        .bind(&key.e)
        .bind(sealed)
        .bind(clock::format(key.created_at))
        .execute(&mut *tx)
        .await?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Keys of a tenant (managed ones only with `managed`).
    pub async fn keys(&self, tenant: Uuid, managed: bool) -> StoreResult<Vec<SigningKey>> {
        let rows: Vec<(String, bool, String, String, String)> = sqlx::query_as(
            "SELECT id, managed, n, e, created_at FROM stream_signing_keys \
             WHERE tenant_id = ? AND managed = ? ORDER BY created_at",
        )
        .bind(tenant.to_string())
        .bind(managed)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, managed, n, e, created)| {
                Ok(SigningKey {
                    id,
                    tenant,
                    managed,
                    n,
                    e,
                    created_at: time_of(Some(created))?.unwrap_or_else(clock::now),
                })
            })
            .collect()
    }

    /// A key by id (any tenant) with its sealed private part.
    pub async fn key(&self, id: &str) -> StoreResult<Option<(SigningKey, Vec<u8>)>> {
        let row: Option<(String, bool, String, String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT tenant_id, managed, n, e, sealed_private, created_at FROM \
             stream_signing_keys WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(tenant, managed, n, e, sealed, created)| {
            Ok((
                SigningKey {
                    id: id.to_owned(),
                    tenant: uuid_of(&tenant)?,
                    managed,
                    n,
                    e,
                    created_at: time_of(Some(created))?.unwrap_or_else(clock::now),
                },
                sealed,
            ))
        })
        .transpose()
    }

    /// Removes a tenant's key.
    pub async fn delete_key(
        &self,
        tenant: Uuid,
        id: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query(
            "DELETE FROM stream_signing_keys WHERE id = ? AND tenant_id = ? AND managed = 0",
        )
        .bind(id)
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Keys of a tenant (at most 1,000 like Cloudflare).
    pub async fn key_count(&self, tenant: Uuid) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM stream_signing_keys WHERE tenant_id = ? AND managed = 0",
        )
        .bind(tenant.to_string())
        .fetch_one(&self.pool)
        .await?)
    }

    // --------------------------------------------------------------------------------- jobs

    /// Queues a job.
    pub async fn create_job(&self, job: &Job) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO stream_jobs (id, tenant_id, video_uid, kind, state, input, token_hash, \
             created_at) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)",
        )
        .bind(&job.id)
        .bind(job.tenant.to_string())
        .bind(&job.video_uid)
        .bind(&job.kind)
        .bind(job.input.to_string())
        .bind(&job.token_hash)
        .bind(clock::format(job.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A job by id.
    pub async fn job(&self, id: &str) -> StoreResult<Option<Job>> {
        let row = sqlx::query(
            "SELECT id, tenant_id, video_uid, kind, state, input, token_hash, runner_id, \
             attempts, error, created_at, started_at FROM stream_jobs WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(job_row).transpose()
    }

    /// Jobs in a state, oldest first.
    pub async fn jobs(&self, state: &str, limit: i64) -> StoreResult<Vec<Job>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, video_uid, kind, state, input, token_hash, runner_id, \
             attempts, error, created_at, started_at FROM stream_jobs WHERE state = ? \
             ORDER BY created_at LIMIT ?",
        )
        .bind(state)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(job_row).collect()
    }

    /// Hands a queued job to a runner (false if it was taken meanwhile).
    pub async fn start_job(&self, id: &str, runner: &str, token_hash: &str) -> StoreResult<bool> {
        let changed = sqlx::query(
            "UPDATE stream_jobs SET state = 'running', runner_id = ?, token_hash = ?, \
             attempts = attempts + 1, started_at = ? WHERE id = ? AND state = 'queued'",
        )
        .bind(runner)
        .bind(token_hash)
        .bind(clock::format(clock::now()))
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    /// Ends a job (`done`, `failed`, or back to `queued` for another attempt).
    pub async fn finish_job(&self, id: &str, state: &str, error: Option<&str>) -> StoreResult<()> {
        let finished = (state != "queued").then(|| clock::format(clock::now()));
        sqlx::query(
            "UPDATE stream_jobs SET state = ?, error = ?, finished_at = ?, \
             runner_id = CASE WHEN ? = 'queued' THEN NULL ELSE runner_id END WHERE id = ?",
        )
        .bind(state)
        .bind(error)
        .bind(finished)
        .bind(state)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Removes finished jobs older than `before`.
    pub async fn prune_jobs(&self, before: OffsetDateTime) -> StoreResult<()> {
        sqlx::query(
            "DELETE FROM stream_jobs WHERE state IN ('done', 'failed') AND finished_at < ?",
        )
        .bind(clock::format(before))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --------------------------------------------------------------------------- watermarks

    /// Stores a watermark profile.
    pub async fn create_watermark(
        &self,
        w: &Watermark,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO stream_watermarks (uid, tenant_id, name, size, width, height, opacity, \
             padding, scale, position, downloaded_from, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&w.uid)
        .bind(w.tenant.to_string())
        .bind(&w.name)
        .bind(w.size)
        .bind(w.width)
        .bind(w.height)
        .bind(w.opacity)
        .bind(w.padding)
        .bind(w.scale)
        .bind(&w.position)
        .bind(&w.downloaded_from)
        .bind(clock::format(w.created_at))
        .execute(&mut *tx)
        .await?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Watermark profiles of a tenant.
    pub async fn watermarks(&self, tenant: Uuid) -> StoreResult<Vec<Watermark>> {
        let rows = sqlx::query(
            "SELECT uid, tenant_id, name, size, width, height, opacity, padding, scale, \
             position, downloaded_from, created_at FROM stream_watermarks WHERE tenant_id = ? \
             ORDER BY created_at",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(watermark_row).collect()
    }

    /// One watermark profile of a tenant.
    pub async fn watermark(&self, tenant: Uuid, uid: &str) -> StoreResult<Option<Watermark>> {
        Ok(self
            .watermarks(tenant)
            .await?
            .into_iter()
            .find(|w| w.uid == uid))
    }

    /// Removes a watermark profile.
    pub async fn delete_watermark(
        &self,
        tenant: Uuid,
        uid: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM stream_watermarks WHERE uid = ? AND tenant_id = ?")
            .bind(uid)
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------------------------ webhook

    /// The tenant's webhook.
    #[allow(clippy::type_complexity)] // one row
    pub async fn webhook(&self, tenant: Uuid) -> StoreResult<Option<Webhook>> {
        let row: Option<(String, Vec<u8>, Option<i64>, Option<String>, String)> = sqlx::query_as(
            "SELECT url, sealed_secret, last_status, last_error, modified_at FROM stream_webhooks \
             WHERE tenant_id = ?",
        )
        .bind(tenant.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(url, sealed_secret, last_status, last_error, modified)| {
            Ok(Webhook {
                tenant,
                url,
                sealed_secret,
                last_status,
                last_error,
                modified_at: time_of(Some(modified))?.unwrap_or_else(clock::now),
            })
        })
        .transpose()
    }

    /// Sets the tenant's webhook.
    pub async fn set_webhook(&self, hook: &Webhook, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO stream_webhooks (tenant_id, url, sealed_secret, modified_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET url = excluded.url, \
             sealed_secret = excluded.sealed_secret, modified_at = excluded.modified_at, \
             last_status = NULL, last_error = NULL",
        )
        .bind(hook.tenant.to_string())
        .bind(&hook.url)
        .bind(&hook.sealed_secret)
        .bind(clock::format(hook.modified_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Removes the tenant's webhook.
    pub async fn delete_webhook(&self, tenant: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM stream_webhooks WHERE tenant_id = ?")
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records the outcome of a notification.
    pub async fn webhook_outcome(
        &self,
        tenant: Uuid,
        status: Option<i64>,
        error: Option<&str>,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE stream_webhooks SET last_status = ?, last_error = ?, last_delivery_at = ? \
             WHERE tenant_id = ?",
        )
        .bind(status)
        .bind(error)
        .bind(clock::format(clock::now()))
        .bind(tenant.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
