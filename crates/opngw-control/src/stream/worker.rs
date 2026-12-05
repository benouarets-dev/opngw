//! Stream's background work (ADR-0131 §4, §5): uploads by URL, expired uploads, scheduled
//! deletions and old jobs.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use tokio::sync::watch;

use super::{Video, state};
use crate::api::AppState;
use crate::clock;

/// Time between passes.
const INTERVAL: Duration = Duration::from_secs(10);
/// Parts of uploads by URL.
const PART: usize = 16 * 1024 * 1024;
/// Redirects followed by an upload by URL.
const MAX_REDIRECTS: usize = 5;

/// Videos being downloaded by this process.
static DOWNLOADING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Runs until `stop` changes.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        run_once(&state).await;
    }
}

/// One pass (also used by tests).
pub async fn run_once(state: &Arc<AppState>) {
    let Ok(db) = super::db(state) else {
        return;
    };
    if let Ok(videos) = db.videos_in_state(state::DOWNLOADING, 20).await {
        for video in videos {
            start_download(Arc::clone(state), video);
        }
    }
    let now = clock::now();
    if let Ok(uploads) = db.expired_uploads(now).await {
        for upload in uploads {
            if let Some(id) = &upload.s3_upload
                && let Ok((client, bucket)) = super::bucket(state, upload.tenant).await
            {
                let key = super::object_key(&upload.video_uid, "original");
                let _ = client.abort_upload(&bucket, &key, id).await;
            }
            let _ = db.delete_upload(&upload.id).await;
        }
    }
    if let Ok(videos) = db.expired_videos(now, 50).await {
        for video in videos {
            let audit =
                crate::audit::AuditEntry::new(None, "stream.video.expire", video.uid.clone())
                    .tenant(video.tenant);
            if db
                .delete_video(video.tenant, &video.uid, Some(audit))
                .await
                .is_ok()
            {
                remove_files(state, &video).await;
            }
        }
    }
    let _ = db.prune_jobs(now - time::Duration::days(7)).await;
    super::jobs::dispatch(state).await;
}

/// Removes every file of a video from the Stream bucket.
pub async fn remove_files(state: &AppState, video: &Video) {
    let Ok((client, bucket)) = super::bucket(state, video.tenant).await else {
        return;
    };
    let prefix = format!("videos/{}/", video.uid);
    let mut token: Option<String> = None;
    loop {
        let Ok(page) = client
            .list(&bucket, &prefix, token.as_deref(), 1000, true)
            .await
        else {
            return;
        };
        for object in &page.objects {
            let _ = client.delete(&bucket, &object.key).await;
        }
        match page.next_token {
            Some(next) if !next.is_empty() => token = Some(next),
            _ => return,
        }
    }
}

/// Downloads an upload by URL in the background unless this process already does.
pub fn start_download(state: Arc<AppState>, video: Video) {
    {
        let Ok(mut set) = DOWNLOADING.lock() else {
            return;
        };
        if !set.insert(video.uid.clone()) {
            return;
        }
    }
    tokio::spawn(async move {
        let uid = video.uid.clone();
        download(&state, video).await;
        if let Ok(mut set) = DOWNLOADING.lock() {
            set.remove(&uid);
        }
    });
}

/// Sets a video to `error` with Cloudflare's reason and tells the webhook.
pub async fn fail(state: &Arc<AppState>, mut video: Video, code: &str, text: &str) {
    let Ok(db) = super::db(state) else {
        return;
    };
    video.state = state::ERROR.into();
    video.error_code = Some(code.into());
    video.error_text = Some(text.into());
    video.modified_at = clock::now();
    if db.put_video(&video, None).await.is_ok() {
        super::webhook::notify(Arc::clone(state), video);
    }
}

async fn download(state: &Arc<AppState>, mut video: Video) {
    let Some(source) = video.source_url.clone() else {
        fail(
            state,
            video,
            "ERR_FETCH_ORIGIN_ERROR",
            "the video has no source URL",
        )
        .await;
        return;
    };
    match fetch_into_bucket(state, &video, &source).await {
        Ok(size) => {
            let Ok(db) = super::db(state) else {
                return;
            };
            // The video may have been deleted meanwhile.
            if db.video(&video.uid).await.ok().flatten().is_none() {
                return;
            }
            video.size = i64::try_from(size).ok();
            if let Err(e) = super::jobs::queue_transcode(&db, &mut video).await {
                tracing::error!(video = %video.uid, error = %e, "stream: cannot queue the job");
            }
        }
        Err(e) => {
            fail(state, video, "ERR_FETCH_ORIGIN_ERROR", &e).await;
        }
    }
}

/// Fetches `url` (following redirects within the same rules) into `videos/<uid>/original`.
async fn fetch_into_bucket(state: &Arc<AppState>, video: &Video, url: &str) -> Result<u64, String> {
    let config = super::config(state);
    let client = super::webhook::http_client();
    let mut url = url.to_owned();
    let mut response = None;
    for _ in 0..=MAX_REDIRECTS {
        let parsed = super::check_url(&url, config.allow_private_addresses).await?;
        let request = hyper::Request::get(parsed.as_str())
            .header(hyper::header::USER_AGENT, "opngw-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        let answer = tokio::time::timeout(Duration::from_secs(60), client.request(request))
            .await
            .map_err(|_| "the origin did not answer within 60 s".to_owned())?
            .map_err(|e| format!("the origin could not be reached: {e}"))?;
        if answer.status().is_redirection() {
            let location = answer
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or("a redirect without Location")?;
            url = parsed
                .join(location)
                .map_err(|_| "an invalid redirect")?
                .to_string();
            continue;
        }
        response = Some(answer);
        break;
    }
    let response = response.ok_or("too many redirects")?;
    if !response.status().is_success() {
        return Err(format!("the origin answered {}", response.status()));
    }
    let limit = video
        .max_size_bytes
        .and_then(|m| u64::try_from(m).ok())
        .unwrap_or(super::MAX_VIDEO_BYTES);
    let (client, bucket) = super::bucket(state, video.tenant)
        .await
        .map_err(|e| e.to_string())?;
    let key = super::object_key(&video.uid, "original");
    let total = store_body(&client, &bucket, &key, None, response.into_body(), limit).await?;
    if total == 0 {
        let _ = client.delete(&bucket, &key).await;
        return Err("the origin sent no data".into());
    }
    Ok(total)
}

/// Streams a body into an object (a multipart upload of 16 MiB parts; one `PUT` if it is
/// smaller); returns its size.
///
/// # Errors
///
/// The body failed, stalled for 60 s, is larger than `limit`, or the object storage refused.
pub async fn store_body<B>(
    client: &crate::bucket_objects::BucketClient,
    bucket: &str,
    key: &str,
    content_type: Option<&str>,
    mut body: B,
    limit: u64,
) -> Result<u64, String>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut buffer = BytesMut::with_capacity(PART);
    let mut parts = Vec::new();
    let mut upload: Option<String> = None;
    let mut total = 0u64;
    let result: Result<(), String> = async {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(60), body.frame())
                .await
                .map_err(|_| "the sender stalled for 60 s".to_owned())?;
            let Some(frame) = frame else { break };
            let frame = frame.map_err(|e| format!("the transfer failed: {e}"))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            total += data.len() as u64;
            if total > limit {
                return Err(format!("the file is larger than {limit} bytes"));
            }
            buffer.extend_from_slice(&data);
            if buffer.len() >= PART {
                let id = if let Some(id) = &upload {
                    id.clone()
                } else {
                    let id = client
                        .create_upload(bucket, key, content_type)
                        .await
                        .map_err(|e| e.to_string())?;
                    upload = Some(id.clone());
                    id
                };
                let number = u32::try_from(parts.len() + 1).unwrap_or(u32::MAX);
                let etag = client
                    .upload_part(bucket, key, &id, number, buffer.split().freeze())
                    .await
                    .map_err(|e| e.to_string())?;
                parts.push((number, etag));
            }
        }
        match &upload {
            None => client
                .put(bucket, key, content_type, buffer.split().freeze())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Some(id) => {
                if !buffer.is_empty() {
                    let number = u32::try_from(parts.len() + 1).unwrap_or(u32::MAX);
                    let etag = client
                        .upload_part(bucket, key, id, number, buffer.split().freeze())
                        .await
                        .map_err(|e| e.to_string())?;
                    parts.push((number, etag));
                }
                client
                    .complete_upload(bucket, key, id, &parts)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
        }
    }
    .await;
    if let Err(e) = result {
        if let Some(id) = &upload {
            let _ = client.abort_upload(bucket, key, id).await;
        }
        return Err(e);
    }
    Ok(total)
}
