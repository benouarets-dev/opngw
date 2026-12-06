//! Stream (ADR-0131 §4–§7): videos of a tenant like Cloudflare Stream. Originals and renditions
//! live in the tenant's Stream bucket (`opngw-stream-<tenant>`, a bucket of the tenant that its
//! own listings leave out); rows in `stream_*` carry Cloudflare's fields. Transcoding runs as
//! one-off containers on runners ([`jobs`]), playback is served on the Stream host through the
//! gateways ([`crate::api::stream_play`]), tokens are RS256 JWTs ([`token`]).
// Cloudflare's numbers are JSON floats; durations in seconds fit an i64.
#![allow(clippy::cast_possible_truncation)]

pub mod jobs;
pub mod token;
pub mod webhook;
pub mod worker;

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::bucket_objects::BucketClient;
use crate::clock;
use crate::store::StorageBucket;

/// Prefix of the tenants' Stream buckets; tenant bucket names never begin with `opngw-`.
pub const BUCKET_PREFIX: &str = "opngw-stream-";
/// Largest basic or direct creator upload (Cloudflare's 200 MB).
pub const MAX_BASIC_UPLOAD: usize = 200 * 1024 * 1024;
/// Largest video of a tus upload (Cloudflare's 30 GB).
pub const MAX_VIDEO_BYTES: u64 = 30 * 1000 * 1000 * 1000;
/// Largest tus chunk (Cloudflare's 209,715,200 bytes).
pub const MAX_CHUNK: usize = 209_715_200;
/// Smallest tus chunk but the last (Cloudflare's 5,242,880 bytes).
pub const MIN_CHUNK: usize = 5_242_880;
/// tus chunks but the last are multiples of 256 KiB.
pub const CHUNK_MULTIPLE: usize = 256 * 1024;
/// Most entries of `allowedOrigins`.
pub const MAX_ORIGINS: usize = 100;
/// Longest `creator`.
pub const MAX_CREATOR: usize = 64;
/// Longest `maxDurationSeconds` (10 hours).
pub const MAX_DURATION_SECONDS: i64 = 36_000;
/// Default lifetime of a direct creator upload URL (30 minutes; at most 6 hours).
pub const DIRECT_UPLOAD_MINUTES: i64 = 30;
/// Longest lifetime of a direct creator upload URL.
pub const DIRECT_UPLOAD_MAX_MINUTES: i64 = 6 * 60;
/// Lifetime of a tus upload without `expiry`.
pub const TUS_HOURS: i64 = 24;

/// States of a video (Cloudflare's).
pub mod state {
    pub const PENDING_UPLOAD: &str = "pendingupload";
    pub const DOWNLOADING: &str = "downloading";
    pub const QUEUED: &str = "queued";
    pub const IN_PROGRESS: &str = "inprogress";
    pub const READY: &str = "ready";
    pub const ERROR: &str = "error";
}

/// `[hosting.stream]`: where videos are played and how many transcoder containers run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Host of the playback URLs (e.g. `stream.example.com`), served by the gateways as a platform
    /// route to `upstream` with caching. Without it playback is under the console origin's
    /// `/api/v1/stream/play/`.
    #[serde(default)]
    pub host: Option<String>,
    /// `host:port` of the control plane's management API as the gateways reach it (as the
    /// console's platform route), required with `host`.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// Where the control plane serves the Stream host for the gateways (e.g. `0.0.0.0:8448`):
    /// plain HTTP inside the installation, never published, only the Stream host's paths. The
    /// management API listens on loopback, so an installation whose gateways run in another
    /// container names this listener in `upstream` (`control:8448`).
    #[serde(default)]
    pub listen: Option<std::net::SocketAddr>,
    /// Transcoder containers running at once in the installation (default 2).
    #[serde(default = "default_jobs")]
    pub concurrent_jobs: u32,
    /// The transcoder image (`<registry>/opngw-transcoder:<release>`); without it videos wait in
    /// `queued`.
    #[serde(default)]
    pub transcoder_image: Option<String>,
    /// Base URL transcoder containers reach the job API at (default: the playback base). The
    /// containers call `<job_url>/jobs/<id>/…`.
    #[serde(default)]
    pub job_url: Option<String>,
    /// PEM file of a private CA the transcoders trust for the job API besides the public roots
    /// (an installation's own ACME directory, ADR-0114: `/shared/sync-ca.pem`); read for every
    /// job and passed to the container as `OPNGW_JOB_CA`.
    #[serde(default)]
    pub job_ca: Option<std::path::PathBuf>,
    /// Upload by URL and webhooks may reach private addresses (labs and tests only).
    #[serde(default)]
    pub allow_private_addresses: bool,
}

const fn default_jobs() -> u32 {
    2
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            host: None,
            upstream: Vec::new(),
            listen: None,
            concurrent_jobs: default_jobs(),
            transcoder_image: None,
            job_url: None,
            job_ca: None,
            allow_private_addresses: false,
        }
    }
}

impl StreamConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(host) = &self.host {
            if host.is_empty()
                || host.contains('/')
                || host.contains(':')
                || host.to_ascii_lowercase() != *host
            {
                return Err(format!(
                    "[hosting.stream] host {host:?} is not a lowercase host"
                ));
            }
            if self.upstream.is_empty() {
                return Err("[hosting.stream] host needs upstream (the management API)".into());
            }
        } else if self.listen.is_some() {
            return Err("[hosting.stream] listen needs host".into());
        }
        if !(1..=64).contains(&self.concurrent_jobs) {
            return Err("[hosting.stream] concurrent_jobs must be 1–64".into());
        }
        Ok(())
    }

    /// Base of playback URLs, without a trailing slash.
    #[must_use]
    pub fn playback_base(&self, tenant_origin: &str) -> String {
        self.host.as_ref().map_or_else(
            || format!("{}/api/v1/stream/play", tenant_origin.trim_end_matches('/')),
            |host| format!("https://{host}"),
        )
    }

    /// Base of one-time upload URLs, without a trailing slash.
    #[must_use]
    pub fn upload_base(&self, tenant_origin: &str) -> String {
        self.host.as_ref().map_or_else(
            || {
                format!(
                    "{}/api/v1/stream/upload",
                    tenant_origin.trim_end_matches('/')
                )
            },
            |host| format!("https://{host}/upload"),
        )
    }

    /// Base of the transcoder containers' job API, without a trailing slash.
    #[must_use]
    pub fn job_base(&self, tenant_origin: &str) -> String {
        self.job_url.as_ref().map_or_else(
            || {
                self.host.as_ref().map_or_else(
                    || format!("{}/api/v1/stream", tenant_origin.trim_end_matches('/')),
                    |host| format!("https://{host}"),
                )
            },
            |url| url.trim_end_matches('/').to_owned(),
        )
    }
}

/// The tenant's Stream bucket.
#[must_use]
pub fn bucket_name(tenant: Uuid) -> String {
    format!("{BUCKET_PREFIX}{}", tenant.simple())
}

/// Object key of a video's file.
#[must_use]
pub fn object_key(uid: &str, file: &str) -> String {
    format!("videos/{uid}/{file}")
}

/// A new id: 32 lowercase hex characters, as Cloudflare's.
#[must_use]
pub fn new_uid() -> String {
    crate::hosting::generate_value(opngw_core::manifest::Generate::Hex, 16)
}

/// Whether `id` looks like a video or key id.
#[must_use]
pub fn valid_uid(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hex SHA-256 of a secret (upload URLs, job tokens).
#[must_use]
pub fn digest_hex(secret: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, secret.as_bytes())
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            use std::fmt::Write;
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Why Stream is not available.
#[derive(Debug, thiserror::Error)]
pub enum Unavailable {
    #[error(
        "Stream needs [hosting] backup_endpoint (the object storage as the control plane reaches it)"
    )]
    NoStorage,
    #[error("the vault is not configured")]
    NoVault,
    #[error("{0}")]
    Failed(String),
}

/// The tenant's Stream bucket, created on first use, and a client with the tenant's console key.
///
/// # Errors
///
/// Stream is not configured or the store failed.
pub async fn bucket(
    state: &crate::api::AppState,
    tenant: Uuid,
) -> Result<(BucketClient, String), Unavailable> {
    let endpoint = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
        .ok_or(Unavailable::NoStorage)?;
    let vault = state.vault.as_deref().ok_or(Unavailable::NoVault)?;
    let name = bucket_name(tenant);
    let exists = db(state)?
        .bucket_exists(&name)
        .await
        .map_err(|e| Unavailable::Failed(e.to_string()))?;
    if !exists {
        let id = Uuid::now_v7();
        let sealed_key = crate::storage::new_data_key(vault, id).map_err(Unavailable::Failed)?;
        let bucket = StorageBucket {
            id,
            tenant_id: tenant,
            name: name.clone(),
            sealed_key,
            created_at: clock::now(),
        };
        let audit = crate::audit::AuditEntry::new(None, "stream.bucket.create", name.clone())
            .tenant(tenant);
        match state.storage.create_storage_bucket(&bucket, audit).await {
            Ok(()) | Err(crate::store::StoreError::Conflict) => {}
            Err(e) => return Err(Unavailable::Failed(e.to_string())),
        }
        state.storage_hub.notify();
    }
    let (key, secret) = crate::storage::console_credentials(&*state.storage, vault, tenant)
        .await
        .map_err(Unavailable::Failed)?;
    let client = BucketClient::new(&endpoint, key, secret).map_err(Unavailable::Failed)?;
    Ok((client, name))
}

/// Stream's tables.
///
/// # Errors
///
/// The store has none (only SQLite stores do).
pub fn db(state: &crate::api::AppState) -> Result<crate::store::stream::StreamDb, Unavailable> {
    state
        .storage
        .stream()
        .ok_or_else(|| Unavailable::Failed("the store has no Stream tables".into()))
}

/// A watermark profile in Cloudflare's shape.
#[must_use]
pub fn watermark_json(w: &crate::store::stream::Watermark) -> Value {
    json!({
        "uid": w.uid,
        "name": w.name,
        "size": w.size,
        "width": w.width,
        "height": w.height,
        "opacity": w.opacity,
        "padding": w.padding,
        "scale": w.scale,
        "position": w.position,
        "downloadedFrom": w.downloaded_from,
        "created": clock::format(w.created_at),
    })
}

/// The watermark of a video in Cloudflare's shape, if it has one.
pub async fn watermark_view(db: &crate::store::stream::StreamDb, video: &Video) -> Option<Value> {
    let uid = video.watermark.as_deref()?;
    db.watermark(video.tenant, uid)
        .await
        .ok()
        .flatten()
        .map(|w| watermark_json(&w))
}

/// The effective Stream settings of an installation.
#[must_use]
pub fn config(state: &crate::api::AppState) -> StreamConfig {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.stream.clone())
        .unwrap_or_default()
}

/// A video as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Video {
    pub uid: String,
    pub tenant: Uuid,
    pub state: String,
    pub pct_complete: f64,
    pub error_code: Option<String>,
    pub error_text: Option<String>,
    pub meta: Map<String, Value>,
    pub creator: Option<String>,
    pub size: Option<i64>,
    pub duration: f64,
    pub width: i64,
    pub height: i64,
    pub require_signed_urls: bool,
    pub allowed_origins: Vec<String>,
    pub thumbnail_pct: f64,
    pub max_duration_seconds: Option<i64>,
    pub max_size_bytes: Option<i64>,
    pub scheduled_deletion: Option<OffsetDateTime>,
    pub upload_expiry: Option<OffsetDateTime>,
    pub source_url: Option<String>,
    pub clipped_from: Option<String>,
    pub clip: Option<(f64, f64)>,
    pub watermark: Option<String>,
    pub renditions: Vec<u32>,
    pub download: Option<String>,
    pub ready_at: Option<OffsetDateTime>,
    pub uploaded_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub modified_at: OffsetDateTime,
}

impl Video {
    /// A new video waiting for its upload.
    #[must_use]
    pub fn new(tenant: Uuid) -> Self {
        let now = clock::now();
        Self {
            uid: new_uid(),
            tenant,
            state: state::PENDING_UPLOAD.into(),
            pct_complete: 0.0,
            error_code: None,
            error_text: None,
            meta: Map::new(),
            creator: None,
            size: None,
            duration: -1.0,
            width: -1,
            height: -1,
            require_signed_urls: false,
            allowed_origins: Vec::new(),
            thumbnail_pct: 0.0,
            max_duration_seconds: None,
            max_size_bytes: None,
            scheduled_deletion: None,
            upload_expiry: None,
            source_url: None,
            clipped_from: None,
            clip: None,
            watermark: None,
            renditions: Vec::new(),
            download: None,
            ready_at: None,
            uploaded_at: None,
            created_at: now,
            modified_at: now,
        }
    }

    /// Whether the first rendition is playable.
    #[must_use]
    pub fn ready_to_stream(&self) -> bool {
        !self.renditions.is_empty()
    }

    /// The video in Cloudflare's REST shape; `base` is the playback base.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // built for this view
    pub fn view(&self, base: &str, watermark: Option<Value>) -> Value {
        let time = |t: Option<OffsetDateTime>| t.map(clock::format);
        let ready = self.ready_to_stream();
        let encoded = |path: String| ready.then_some(path);
        json!({
            "uid": self.uid,
            "creator": self.creator,
            "thumbnail": encoded(format!("{base}/{}/thumbnails/thumbnail.jpg", self.uid)),
            "thumbnailTimestampPct": self.thumbnail_pct,
            "readyToStream": ready,
            "readyToStreamAt": time(self.ready_at),
            "status": {
                "state": self.state,
                "pctComplete": format!("{:.0}", self.pct_complete),
                "errorReasonCode": self.error_code.clone().unwrap_or_default(),
                "errorReasonText": self.error_text.clone().unwrap_or_default(),
            },
            "meta": self.meta,
            "created": clock::format(self.created_at),
            "modified": clock::format(self.modified_at),
            "scheduledDeletion": time(self.scheduled_deletion),
            "size": self.size.unwrap_or(0),
            "preview": encoded(format!("{base}/{}/watch", self.uid)),
            "allowedOrigins": self.allowed_origins,
            "requireSignedURLs": self.require_signed_urls,
            "uploaded": time(self.uploaded_at),
            "uploadExpiry": time(self.upload_expiry),
            "maxSizeBytes": self.max_size_bytes,
            "maxDurationSeconds": self.max_duration_seconds.unwrap_or(-1),
            "duration": self.duration,
            "input": { "width": self.width, "height": self.height },
            "playback": {
                "hls": format!("{base}/{}/manifest/video.m3u8", self.uid),
                "dash": format!("{base}/{}/manifest/video.mpd", self.uid),
            },
            "watermark": watermark,
            "clippedFrom": self.clipped_from,
            "liveInput": null,
            "publicDetails": null,
        })
    }

    /// The video in the shape of the Workers `stream` binding (`id`, `hlsPlaybackUrl`, …).
    #[must_use]
    pub fn binding_view(&self, base: &str) -> Value {
        let time = |t: Option<OffsetDateTime>| t.map(clock::format);
        json!({
            "id": self.uid,
            "creator": self.creator,
            "meta": self.meta,
            "allowedOrigins": self.allowed_origins,
            "requireSignedURLs": self.require_signed_urls,
            "scheduledDeletion": time(self.scheduled_deletion),
            "created": clock::format(self.created_at),
            "modified": clock::format(self.modified_at),
            "uploaded": time(self.uploaded_at),
            "thumbnail": format!("{base}/{}/thumbnails/thumbnail.jpg", self.uid),
            "thumbnailTimestampPct": self.thumbnail_pct,
            "preview": format!("{base}/{}/watch", self.uid),
            "hlsPlaybackUrl": format!("{base}/{}/manifest/video.m3u8", self.uid),
            "dashPlaybackUrl": format!("{base}/{}/manifest/video.mpd", self.uid),
            "readyToStream": self.ready_to_stream(),
            "readyToStreamAt": time(self.ready_at),
            "status": {
                "state": self.state,
                "pctComplete": format!("{:.0}", self.pct_complete),
                "errorReasonCode": self.error_code.clone().unwrap_or_default(),
                "errorReasonText": self.error_text.clone().unwrap_or_default(),
            },
            "duration": self.duration,
            "size": self.size.unwrap_or(0),
            "input": { "width": self.width, "height": self.height },
            "maxDurationSeconds": self.max_duration_seconds.unwrap_or(-1),
            "maxSizeBytes": self.max_size_bytes,
            "uploadExpiry": time(self.upload_expiry),
            "clippedFromId": self.clipped_from,
            "watermark": self.watermark.as_ref().map(|uid| json!({ "id": uid })),
        })
    }
}

/// Settings of a new or changed video, from any of the API's forms (JSON bodies, tus metadata,
/// the binding). Absent fields stay as they are.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct VideoParams {
    pub meta: Option<Map<String, Value>>,
    pub name: Option<String>,
    pub creator: Option<String>,
    pub allowed_origins: Option<Vec<String>>,
    pub require_signed_urls: Option<bool>,
    pub thumbnail_pct: Option<f64>,
    /// `Some(None)` clears it.
    pub scheduled_deletion: Option<Option<OffsetDateTime>>,
    pub max_duration_seconds: Option<i64>,
    pub upload_expiry: Option<OffsetDateTime>,
    pub watermark: Option<String>,
}

impl VideoParams {
    /// Reads Cloudflare's JSON fields (`meta`, `name`, `creator`, `allowedOrigins`,
    /// `requireSignedURLs`, `thumbnailTimestampPct`, `scheduledDeletion`, `maxDurationSeconds`,
    /// `uploadExpiry`/`expiry`, `watermark` as `{uid}` or an id).
    ///
    /// # Errors
    ///
    /// Returns which field is invalid.
    pub fn from_json(body: &Map<String, Value>) -> Result<Self, String> {
        let mut params = Self::default();
        if let Some(meta) = body.get("meta").filter(|v| !v.is_null()) {
            params.meta = Some(meta.as_object().cloned().ok_or("meta must be an object")?);
        }
        if let Some(name) = body.get("name").and_then(Value::as_str) {
            params.name = Some(name.to_owned());
        }
        if let Some(creator) = body.get("creator").filter(|v| !v.is_null()) {
            params.creator = Some(
                creator
                    .as_str()
                    .ok_or("creator must be a string")?
                    .to_owned(),
            );
        }
        if let Some(origins) = body.get("allowedOrigins").filter(|v| !v.is_null()) {
            let list = origins
                .as_array()
                .ok_or("allowedOrigins must be an array")?
                .iter()
                .map(|o| o.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or("allowedOrigins must be strings")?;
            params.allowed_origins = Some(list);
        }
        if let Some(signed) = body.get("requireSignedURLs").filter(|v| !v.is_null()) {
            params.require_signed_urls = Some(
                signed
                    .as_bool()
                    .ok_or("requireSignedURLs must be a boolean")?,
            );
        }
        if let Some(pct) = body.get("thumbnailTimestampPct").filter(|v| !v.is_null()) {
            params.thumbnail_pct = Some(
                pct.as_f64()
                    .ok_or("thumbnailTimestampPct must be a number")?,
            );
        }
        if let Some(deletion) = body.get("scheduledDeletion") {
            params.scheduled_deletion = Some(match deletion {
                Value::Null => None,
                Value::String(s) => Some(parse_time(s, "scheduledDeletion")?),
                _ => return Err("scheduledDeletion must be an RFC 3339 time or null".into()),
            });
        }
        if let Some(max) = body.get("maxDurationSeconds").filter(|v| !v.is_null()) {
            params.max_duration_seconds = Some(
                max.as_f64()
                    .ok_or("maxDurationSeconds must be a number")?
                    .ceil() as i64,
            );
        }
        for field in ["uploadExpiry", "expiry"] {
            if let Some(expiry) = body.get(field).and_then(Value::as_str) {
                params.upload_expiry = Some(parse_time(expiry, field)?);
            }
        }
        match body.get("watermark") {
            Some(Value::Object(w)) => {
                params.watermark = w.get("uid").and_then(Value::as_str).map(str::to_owned);
            }
            Some(Value::String(id)) => params.watermark = Some(id.clone()),
            _ => {}
        }
        if let Some(id) = body.get("watermarkId").and_then(Value::as_str) {
            params.watermark = Some(id.to_owned());
        }
        params.validate()?;
        Ok(params)
    }

    /// Reads tus `Upload-Metadata` (`key base64,key,…`).
    ///
    /// # Errors
    ///
    /// Returns which entry is invalid.
    pub fn from_tus(metadata: &str) -> Result<Self, String> {
        use base64::Engine as _;
        let mut params = Self::default();
        for entry in metadata.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (key, value) = entry.split_once(' ').unwrap_or((entry, ""));
            let value = base64::engine::general_purpose::STANDARD
                .decode(value.trim())
                .ok()
                .and_then(|v| String::from_utf8(v).ok())
                .ok_or_else(|| format!("Upload-Metadata {key}: not base64 UTF-8"))?;
            match key.to_ascii_lowercase().as_str() {
                "name" | "filename" => params.name = Some(value),
                "requiresignedurls" => params.require_signed_urls = Some(true),
                "allowedorigins" => {
                    params.allowed_origins = Some(
                        value
                            .split(',')
                            .map(str::trim)
                            .filter(|o| !o.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    );
                }
                "thumbnailtimestamppct" => {
                    params.thumbnail_pct = Some(
                        value
                            .parse()
                            .map_err(|_| "thumbnailtimestamppct must be a number")?,
                    );
                }
                "watermark" => params.watermark = Some(value),
                "scheduleddeletion" => {
                    params.scheduled_deletion = Some(Some(parse_time(&value, key)?));
                }
                "maxdurationseconds" => {
                    params.max_duration_seconds = Some(
                        value
                            .parse::<f64>()
                            .map_err(|_| "maxdurationseconds must be a number")?
                            .ceil() as i64,
                    );
                }
                "expiry" => params.upload_expiry = Some(parse_time(&value, key)?),
                // Cloudflare ignores what it does not know (e.g. filetype).
                _ => {}
            }
        }
        params.validate()?;
        Ok(params)
    }

    fn validate(&self) -> Result<(), String> {
        if let Some(creator) = &self.creator
            && creator.chars().count() > MAX_CREATOR
        {
            return Err(format!("creator has at most {MAX_CREATOR} characters"));
        }
        if let Some(origins) = &self.allowed_origins {
            if origins.len() > MAX_ORIGINS {
                return Err(format!("allowedOrigins has at most {MAX_ORIGINS} entries"));
            }
            if let Some(bad) = origins.iter().find(|o| !valid_origin(o)) {
                return Err(format!(
                    "allowedOrigins: {bad:?} is not a host (example.com, *.example.com or host:port)"
                ));
            }
        }
        if let Some(pct) = self.thumbnail_pct
            && !(0.0..=1.0).contains(&pct)
        {
            return Err("thumbnailTimestampPct must be between 0 and 1".into());
        }
        if let Some(max) = self.max_duration_seconds
            && !(1..=MAX_DURATION_SECONDS).contains(&max)
        {
            return Err(format!(
                "maxDurationSeconds must be between 1 and {MAX_DURATION_SECONDS}"
            ));
        }
        if let Some(Some(at)) = self.scheduled_deletion {
            let now = clock::now();
            if at < now + time::Duration::days(30) || at > now + time::Duration::days(1096) {
                return Err(
                    "scheduledDeletion must be at least 30 days and at most 1,096 days ahead"
                        .into(),
                );
            }
        }
        if let Some(meta) = &self.meta
            && serde_json::to_string(meta).map_or(0, |s| s.len()) > 16 * 1024
        {
            return Err("meta has at most 16 KiB".into());
        }
        Ok(())
    }

    /// Applies the settings to a video.
    pub fn apply(self, video: &mut Video) {
        if let Some(meta) = self.meta {
            video.meta = meta;
        }
        if let Some(name) = self.name {
            video.meta.insert("name".into(), Value::String(name));
        }
        if let Some(creator) = self.creator {
            video.creator = (!creator.is_empty()).then_some(creator);
        }
        if let Some(origins) = self.allowed_origins {
            video.allowed_origins = origins;
        }
        if let Some(signed) = self.require_signed_urls {
            video.require_signed_urls = signed;
        }
        if let Some(pct) = self.thumbnail_pct {
            video.thumbnail_pct = pct;
        }
        if let Some(deletion) = self.scheduled_deletion {
            video.scheduled_deletion = deletion;
        }
        if let Some(max) = self.max_duration_seconds {
            video.max_duration_seconds = Some(max);
        }
        if let Some(expiry) = self.upload_expiry {
            video.upload_expiry = Some(expiry);
        }
        if let Some(watermark) = self.watermark {
            video.watermark = (!watermark.is_empty()).then_some(watermark);
        }
        video.modified_at = clock::now();
    }
}

fn parse_time(text: &str, field: &str) -> Result<OffsetDateTime, String> {
    clock::parse(text).map_err(|_| format!("{field} must be an RFC 3339 time"))
}

/// An entry of `allowedOrigins`: a host, `*.` and a host, optionally with a port.
#[must_use]
pub fn valid_origin(origin: &str) -> bool {
    let host = origin.strip_prefix("*.").unwrap_or(origin);
    let host = host.rsplit_once(':').map_or(
        host,
        |(h, port)| {
            if port.parse::<u16>().is_ok() { h } else { "" }
        },
    );
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Whether a request from `origin` (the `Origin` or `Referer` host) may play a video limited to
/// `allowed` (empty: everyone).
#[must_use]
pub fn origin_allowed(allowed: &[String], origin: Option<&str>) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Some(origin) = origin else {
        return false;
    };
    let host = origin
        .split_once("://")
        .map_or(origin, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let bare = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h);
    allowed.iter().any(|entry| {
        let entry = entry.to_ascii_lowercase();
        if let Some(parent) = entry.strip_prefix("*.") {
            let parent = parent.rsplit_once(':').map_or(parent, |(h, _)| h);
            bare.ends_with(&format!(".{parent}"))
        } else if entry.contains(':') {
            host == entry
        } else {
            bare == entry
        }
    })
}

/// Whether an address may be fetched or notified (no loopback, private, link-local, unique local
/// or unspecified addresses).
#[must_use]
pub fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                // 100.64.0.0/10 (shared address space)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_address(IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Checks that `url` is `http(s)` and resolves only to public addresses (unless allowed).
///
/// # Errors
///
/// Returns why the URL is refused.
pub async fn check_url(url: &str, allow_private: bool) -> Result<url::Url, String> {
    let parsed = url::Url::parse(url).map_err(|_| format!("{url:?} is not a URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http and https URLs are accepted".into());
    }
    let host = parsed.host_str().ok_or("the URL has no host")?.to_owned();
    if allow_private {
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| format!("{host} does not resolve"))?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !public_address(a.ip())) {
        return Err(format!("{host} is not a public address"));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests;
