//! Transcoding jobs (ADR-0131 §5). A finished upload queues a `transcode` job; MP4 downloads
//! queue a `download` job. Jobs run as one-off transcoder containers on runners and report
//! through the job API with a token only the container holds.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use opngw_proto::runner::{ContainerJob, ContainerJobReport};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::{Video, state};
use crate::api::AppState;
use crate::clock;
use crate::store::stream::{Job, StreamDb};

/// Attempts of a job whose runner went away.
const MAX_ATTEMPTS: i64 = 3;

/// Runners that take one-off containers, and containers that ended.
#[derive(Debug, Default)]
pub struct ContainerHub {
    runners: Mutex<HashMap<Uuid, (u64, mpsc::Sender<ContainerJob>)>>,
    generation: AtomicUsize,
    next: AtomicUsize,
    ended: Mutex<Vec<ContainerJobReport>>,
}

impl ContainerHub {
    /// A runner opened its stream; returns the registration's generation.
    pub fn register(&self, node: Uuid, sender: mpsc::Sender<ContainerJob>) -> u64 {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) as u64;
        if let Ok(mut runners) = self.runners.lock() {
            runners.insert(node, (generation, sender));
        }
        generation
    }

    /// A runner's stream ended (unless it opened a newer one).
    pub fn unregister(&self, node: Uuid, generation: u64) {
        if let Ok(mut runners) = self.runners.lock()
            && runners.get(&node).is_some_and(|(g, _)| *g == generation)
        {
            runners.remove(&node);
        }
    }

    /// Whether a runner takes containers now.
    #[must_use]
    pub fn connected(&self, node: Uuid) -> bool {
        self.runners.lock().is_ok_and(|r| r.contains_key(&node))
    }

    /// The next runner, in turn.
    #[must_use]
    /// Of the connected runners that `runs` lets run container jobs, the next in turn.
    pub fn pick(&self, runs: impl Fn(Uuid) -> bool) -> Option<(Uuid, mpsc::Sender<ContainerJob>)> {
        let runners = self.runners.lock().ok()?;
        let mut list: Vec<_> = runners
            .iter()
            .filter(|(n, _)| runs(**n))
            .map(|(n, (_, s))| (*n, s.clone()))
            .collect();
        if list.is_empty() {
            return None;
        }
        list.sort_by_key(|(n, _)| *n);
        let i = self.next.fetch_add(1, Ordering::Relaxed) % list.len();
        Some(list.swap_remove(i))
    }

    /// A container ended (reported by its runner).
    pub fn ended(&self, _node: Uuid, report: ContainerJobReport) {
        if let Ok(mut ended) = self.ended.lock() {
            ended.push(report);
        }
    }

    fn take_ended(&self) -> Vec<ContainerJobReport> {
        self.ended
            .lock()
            .map_or_else(|_| Vec::new(), |mut e| std::mem::take(&mut *e))
    }
}

/// The outcome of a media job: the output's content type, or Cloudflare's code and message.
pub type MediaOutcome = Result<String, (u16, String)>;

/// Callers waiting for media jobs.
static MEDIA: LazyLock<Mutex<HashMap<String, oneshot::Sender<MediaOutcome>>>> =
    LazyLock::new(Mutex::default);

/// Waits for the outcome of the media job `id`.
#[must_use]
pub fn await_media(id: &str) -> oneshot::Receiver<MediaOutcome> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut waiting) = MEDIA.lock() {
        waiting.insert(id.to_owned(), tx);
    }
    rx
}

/// Gives a media job's outcome to its caller.
pub fn media_done(id: &str, outcome: MediaOutcome) {
    if let Some(tx) = MEDIA.lock().ok().and_then(|mut w| w.remove(id)) {
        let _ = tx.send(outcome);
    }
}

/// How long a job may run.
#[must_use]
pub fn timeout_of(kind: &str) -> time::Duration {
    match kind {
        "media" => time::Duration::seconds(120),
        "download" => time::Duration::hours(2),
        _ => time::Duration::hours(4),
    }
}

/// A job for `video` of `kind` with `input`.
#[must_use]
pub fn new_job(video: &Video, kind: &str, input: Value) -> Job {
    Job {
        id: super::new_uid(),
        tenant: video.tenant,
        video_uid: Some(video.uid.clone()),
        kind: kind.into(),
        state: "queued".into(),
        input,
        // Replaced by the token handed to the container when it starts.
        token_hash: String::new(),
        runner: None,
        attempts: 0,
        error: None,
        created_at: clock::now(),
        started_at: None,
    }
}

/// What the transcoder needs for a video: the original (or the clip's source and range), the
/// thumbnail position, the duration limit and the watermark.
#[must_use]
pub fn transcode_input(video: &Video) -> Value {
    let source = video.clipped_from.as_deref().unwrap_or(&video.uid);
    json!({
        "video": video.uid,
        "source": super::object_key(source, "original"),
        "clip": video.clip.map(|(start, end)| json!([start, end])),
        "thumbnail_pct": video.thumbnail_pct,
        "max_duration_seconds": video.max_duration_seconds,
        "watermark": video.watermark,
    })
}

/// Marks the upload of `video` finished and queues its transcoding.
///
/// # Errors
///
/// The store failed.
pub async fn queue_transcode(db: &StreamDb, video: &mut Video) -> crate::store::StoreResult<()> {
    let now = clock::now();
    video.state = super::state::QUEUED.into();
    video.pct_complete = 0.0;
    video.uploaded_at.get_or_insert(now);
    video.modified_at = now;
    db.put_video(video, None).await?;
    db.create_job(&new_job(video, "transcode", transcode_input(video)))
        .await
}

/// Ends a job as failed and tells whom it concerns: the video (`error` and the webhook), its
/// download or the waiting media caller.
pub async fn failed(state: &Arc<AppState>, db: &StreamDb, job: &Job, code: &str, text: &str) {
    let _ = db.finish_job(&job.id, "failed", Some(text)).await;
    match job.kind.as_str() {
        "media" => media_done(&job.id, Err((9523, text.to_owned()))),
        "download" => {
            if let Some(uid) = &job.video_uid
                && let Ok(Some(mut video)) = db.video(uid).await
            {
                video.download = Some("error".into());
                let _ = db.put_video(&video, None).await;
            }
        }
        _ => {
            if let Some(uid) = &job.video_uid
                && let Ok(Some(video)) = db.video(uid).await
            {
                super::worker::fail(state, video, code, text).await;
            }
        }
    }
}

/// The job's input for the container: the stored input plus the watermark's settings.
async fn container_input(db: &StreamDb, job: &Job) -> Value {
    let mut input = job.input.clone();
    if let Some(uid) = input
        .get("watermark")
        .and_then(Value::as_str)
        .map(str::to_owned)
        && let Ok(Some(w)) = db.watermark(job.tenant, &uid).await
    {
        input["watermark"] = json!({
            "uid": w.uid, "opacity": w.opacity, "padding": w.padding,
            "scale": w.scale, "position": w.position,
        });
    } else if let Some(obj) = input.as_object_mut() {
        obj.remove("watermark");
    }
    input
}

/// Hands queued jobs to runners (ADR-0131 §5): at most `concurrent_jobs` run at once, media jobs
/// first; jobs whose runner went away are queued again (three attempts), jobs past their time
/// fail. Without a transcoder image jobs wait.
#[allow(clippy::too_many_lines)] // one pass: ended containers, running jobs, new ones
pub async fn dispatch(state: &Arc<AppState>) {
    let Ok(db) = super::db(state) else {
        return;
    };
    let hub = &state.runner_hub.containers;
    for report in hub.take_ended() {
        if let Ok(Some(job)) = db.job(&report.id).await
            && job.state == "running"
        {
            let why = if report.error.is_empty() {
                format!("the transcoder exited with {}", report.exit_code)
            } else {
                report.error.clone()
            };
            failed(state, &db, &job, "ERR_UNKNOWN", &why).await;
        }
    }
    let config = super::config(state);
    let Some(image) = config.transcoder_image.clone() else {
        return;
    };
    let Ok(running) = db.jobs("running", 1000).await else {
        return;
    };
    let now = clock::now();
    let mut busy = 0usize;
    for job in &running {
        let started = job.started_at.unwrap_or(job.created_at);
        let lost = now - started > time::Duration::minutes(2)
            && job
                .runner
                .as_deref()
                .and_then(|r| r.parse::<Uuid>().ok())
                .is_none_or(|r| !hub.connected(r));
        let late = now - started > timeout_of(&job.kind) + time::Duration::minutes(1);
        if late {
            failed(
                state,
                &db,
                job,
                "ERR_UNKNOWN",
                "the transcoder did not finish in time",
            )
            .await;
        } else if lost && job.attempts < MAX_ATTEMPTS && job.kind != "media" {
            let _ = db.finish_job(&job.id, "queued", None).await;
        } else if lost {
            failed(
                state,
                &db,
                job,
                "ERR_UNKNOWN",
                "the runner of the transcoder went away",
            )
            .await;
        } else {
            busy += 1;
        }
    }
    let free = (config.concurrent_jobs as usize).saturating_sub(busy);
    if free == 0 {
        return;
    }
    let Ok(mut queued) = db.jobs("queued", 100).await else {
        return;
    };
    queued.sort_by_key(|j| j.kind != "media");
    let base = config.job_base(&state.tenant_origin);
    let ca = job_ca(&config).await;
    // Only runners whose engine runs container jobs (`RuntimeInfo.workloads`).
    let runtimes = crate::runner_workloads::runtimes(state.runners.as_ref())
        .await
        .unwrap_or_default();
    let needed = std::collections::BTreeSet::from([crate::runner_workloads::CONTAINER_JOBS]);
    let runs =
        |node: Uuid| crate::runner_workloads::missing(runtimes.get(&node), &needed).is_empty();
    for job in queued.into_iter().take(free) {
        let Some((node, sender)) = hub.pick(runs) else {
            return;
        };
        let token = super::new_uid() + &super::new_uid();
        if !db
            .start_job(&job.id, &node.to_string(), &super::digest_hex(&token))
            .await
            .unwrap_or(false)
        {
            continue;
        }
        let input = container_input(&db, &job).await;
        let mut env = HashMap::from([
            (
                "OPNGW_JOB_URL".to_owned(),
                format!("{base}/jobs/{}", job.id),
            ),
            ("OPNGW_JOB_TOKEN".to_owned(), token),
            ("OPNGW_JOB_KIND".to_owned(), job.kind.clone()),
            ("OPNGW_JOB_INPUT".to_owned(), input.to_string()),
        ]);
        if let Some(ca) = &ca {
            env.insert("OPNGW_JOB_CA".to_owned(), ca.clone());
        }
        let message = ContainerJob {
            id: job.id.clone(),
            image: image.clone(),
            env,
            timeout_seconds: u32::try_from(timeout_of(&job.kind).whole_seconds()).unwrap_or(3600),
            memory_bytes: 0,
            cpus_milli: 0,
        };
        tracing::info!(job = %job.id, kind = job.kind, runner = %node, "stream job handed out");
        if sender.send(message).await.is_err() {
            let _ = db.finish_job(&job.id, "queued", None).await;
        }
    }
}

/// The private CA the transcoders trust for the job API (`[hosting.stream] job_ca`), read for
/// every round so a root written later (`/shared/sync-ca.pem`) is picked up.
pub async fn job_ca(config: &super::StreamConfig) -> Option<String> {
    let path = config.job_ca.as_ref()?;
    match tokio::fs::read_to_string(path).await {
        Ok(pem) if pem.contains("-----BEGIN CERTIFICATE-----") => Some(pem),
        Ok(_) => {
            tracing::warn!(path = %path.display(), "[hosting.stream] job_ca holds no certificate");
            None
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read [hosting.stream] job_ca");
            None
        }
    }
}

/// A job's progress (`pct` 0–100): the video is in progress.
///
/// # Errors
///
/// The store failed.
pub async fn progress(db: &StreamDb, job: &Job, pct: f64) -> crate::store::StoreResult<()> {
    if job.kind != "transcode" {
        return Ok(());
    }
    if let Some(uid) = &job.video_uid
        && let Some(mut video) = db.video(uid).await?
        && matches!(video.state.as_str(), state::QUEUED | state::IN_PROGRESS)
    {
        video.state = state::IN_PROGRESS.into();
        video.pct_complete = pct.clamp(0.0, 100.0);
        video.modified_at = clock::now();
        db.put_video(&video, None).await?;
    }
    Ok(())
}

/// A job's result (the container's `POST …/result`).
///
/// # Errors
///
/// The store failed.
pub async fn finish(
    state: &Arc<AppState>,
    db: &StreamDb,
    job: &Job,
    result: &Value,
) -> crate::store::StoreResult<()> {
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let text = |name: &str| {
        result
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    if !ok {
        let code = text("error_code");
        let code = if code.is_empty() {
            "ERR_UNKNOWN".to_owned()
        } else {
            code
        };
        let reason = text("error_text");
        if job.kind == "media" {
            let _ = db.finish_job(&job.id, "failed", Some(&reason)).await;
            media_done(&job.id, Err((code.parse().unwrap_or(9523), reason)));
            return Ok(());
        }
        failed(state, db, job, &code, &reason).await;
        return Ok(());
    }
    db.finish_job(&job.id, "done", None).await?;
    match job.kind.as_str() {
        "media" => media_done(&job.id, Ok(text("content_type"))),
        "download" => {
            if let Some(uid) = &job.video_uid
                && let Some(mut video) = db.video(uid).await?
            {
                video.download = Some("ready".into());
                db.put_video(&video, None).await?;
            }
        }
        _ => {
            if let Some(uid) = &job.video_uid
                && let Some(mut video) = db.video(uid).await?
            {
                let now = clock::now();
                video.state = state::READY.into();
                video.pct_complete = 100.0;
                video.error_code = None;
                video.error_text = None;
                video.duration = result
                    .get("duration")
                    .and_then(Value::as_f64)
                    .unwrap_or(-1.0);
                video.width = result.get("width").and_then(Value::as_i64).unwrap_or(-1);
                video.height = result.get("height").and_then(Value::as_i64).unwrap_or(-1);
                video.renditions = result
                    .get("renditions")
                    .and_then(Value::as_array)
                    .map_or_else(Vec::new, |r| {
                        r.iter()
                            .filter_map(|h| h.as_u64().and_then(|h| u32::try_from(h).ok()))
                            .collect()
                    });
                video.ready_at = Some(now);
                video.modified_at = now;
                db.put_video(&video, None).await?;
                super::webhook::notify(Arc::clone(state), video);
            }
        }
    }
    Ok(())
}
