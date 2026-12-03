//! In-dashboard updates (ADR-0079): releases of opngw per channel, read from the GitHub releases
//! API and cached, and update jobs exchanged with the updater container through files in a
//! directory only the two share.
//!
//! - `request.json` (written here): `{id, version, channel, requested_by, requested_at}`
//! - `status.json` (written by the updater): `{id, version, channel, requested_by, requested_at,
//!   state, started_at, finished_at, message}`
//! - `log.txt` (written by the updater): the installer's output of the current job

use std::cmp::Ordering;
use std::fmt;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;

use crate::config::UpdatesConfig;
use crate::store::{StoreResult, UpdateStore};

/// How long a list of releases is used before GitHub is asked again.
const CACHE: Duration = Duration::from_mins(10);
/// How long a failure to list releases is kept (GitHub's rate limit is per address).
const ERROR_CACHE: Duration = Duration::from_secs(60);
/// A manual check fetches again at most this often (GitHub allows 60 anonymous requests an hour).
const MIN_CHECK: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(20);
/// Releases listed per channel.
pub const LISTED: usize = 10;
/// Lines of the installer's output returned with a job.
pub const LOG_LINES: usize = 200;
/// Bytes read from the end of the log at most.
const LOG_BYTES: u64 = 256 * 1024;

/// A semantic version (`1.2.3`, `1.2.3-beta.1`); a leading `v` and build metadata are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<Identifier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    Numeric(u64),
    Alphanumeric(String),
}

impl Ord for Identifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alphanumeric(_)) => Ordering::Less,
            (Self::Alphanumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alphanumeric(a), Self::Alphanumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Identifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Version {
    /// Parses `1.2.3`, `v1.2.3` or `1.2.3-beta.1` (build metadata after `+` is ignored).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split_once('+').map_or(text, |(v, _)| v);
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let number = |s: &str| {
            (!s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u64>().ok())
                .flatten()
        };
        let mut parts = core.split('.');
        let major = number(parts.next()?)?;
        let minor = number(parts.next()?)?;
        let patch = number(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre
                .split('.')
                .map(|part| {
                    if part.is_empty()
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        None
                    } else if let Some(n) = number(part) {
                        Some(Identifier::Numeric(n))
                    } else {
                        Some(Identifier::Alphanumeric(part.to_owned()))
                    }
                })
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Whether this is a prerelease (`1.2.3-beta.1`).
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release ranks above its prereleases.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (i, part) in self.pre.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match part {
                Identifier::Numeric(n) => write!(f, "{n}")?,
                Identifier::Alphanumeric(s) => f.write_str(s)?,
            }
        }
        Ok(())
    }
}

/// Release channel: `final` offers final releases only, `beta` prereleases as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// Final releases (`vX.Y.Z`).
    #[default]
    Final,
    /// Final releases and prereleases (`vX.Y.Z-beta.N`).
    Beta,
}

impl Channel {
    /// Name as stored and sent.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Final => "final",
            Self::Beta => "beta",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "final" => Some(Self::Final),
            "beta" => Some(Self::Beta),
            _ => None,
        }
    }
}

/// A published release of opngw.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Release {
    /// Version without the leading `v`, e.g. `0.1.11` or `0.2.0-beta.1`.
    pub version: String,
    /// Title of the release.
    pub name: String,
    /// Release notes (Markdown).
    pub notes: String,
    /// Publication time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub published_at: Option<OffsetDateTime>,
    /// Page of the release on GitHub.
    pub url: String,
    /// Whether it is a prerelease (beta channel only).
    pub prerelease: bool,
    #[serde(skip)]
    #[schema(ignore)]
    parsed: Option<Version>,
}

impl Release {
    /// The parsed version.
    #[must_use]
    pub fn parsed(&self) -> Option<&Version> {
        self.parsed.as_ref()
    }
}

/// Releases of a channel, newest (highest version) first: final releases for `final`, every
/// release for `beta`.
#[must_use]
pub fn channel_releases(releases: &[Release], channel: Channel) -> Vec<Release> {
    let mut list: Vec<Release> = releases
        .iter()
        .filter(|r| r.parsed.is_some() && (channel == Channel::Beta || !r.prerelease))
        .cloned()
        .collect();
    list.sort_by(|a, b| b.parsed.cmp(&a.parsed));
    list
}

/// Releases from a GitHub releases API answer; drafts and tags that are no version are skipped.
#[must_use]
pub fn parse_releases(value: &Value) -> Vec<Release> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| !r["draft"].as_bool().unwrap_or(false))
        .filter_map(|r| {
            let tag = r["tag_name"].as_str()?;
            let parsed = Version::parse(tag)?;
            Some(Release {
                version: parsed.to_string(),
                name: r["name"]
                    .as_str()
                    .filter(|n| !n.is_empty())
                    .unwrap_or(tag)
                    .to_owned(),
                notes: r["body"].as_str().unwrap_or_default().to_owned(),
                published_at: r["published_at"]
                    .as_str()
                    .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok()),
                url: r["html_url"].as_str().unwrap_or_default().to_owned(),
                prerelease: r["prerelease"].as_bool().unwrap_or(false) || parsed.is_prerelease(),
                parsed: Some(parsed),
            })
        })
        .collect()
}

/// State of an update job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    /// Requested; the updater has not picked it up yet.
    Pending,
    /// The updater runs the installer.
    Running,
    /// The installation runs the requested version.
    Succeeded,
    /// The installer failed or was interrupted; `message` says why.
    Failed,
}

/// An update job: the request and what the updater reported.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Job {
    /// Id of the request.
    pub id: String,
    /// Version to install, without the leading `v`.
    pub version: String,
    /// Channel the version was chosen from.
    pub channel: Option<Channel>,
    /// State.
    pub state: JobState,
    /// E-mail address of the person who asked for it.
    pub requested_by: Option<String>,
    /// When it was requested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub requested_at: Option<OffsetDateTime>,
    /// When the updater started it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// When it ended.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Outcome for people, e.g. why it failed.
    pub message: Option<String>,
    /// The last lines of the installer's output.
    pub log: String,
}

impl Job {
    /// Whether the job still runs or waits for the updater.
    #[must_use]
    pub const fn active(&self) -> bool {
        matches!(self.state, JobState::Pending | JobState::Running)
    }

    fn from_file(value: &Value) -> Option<Self> {
        let text = |key: &str| value[key].as_str().map(str::to_owned);
        let at = |key: &str| {
            value[key]
                .as_str()
                .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        };
        Some(Self {
            id: text("id")?,
            version: text("version")?,
            channel: value["channel"].as_str().and_then(Channel::parse),
            state: value["state"]
                .as_str()
                .map_or(Some(JobState::Pending), |s| {
                    serde_json::from_value(Value::String(s.to_owned())).ok()
                })?,
            requested_by: text("requested_by"),
            requested_at: at("requested_at"),
            started_at: at("started_at"),
            finished_at: at("finished_at"),
            message: text("message").filter(|m| !m.is_empty()),
            log: String::new(),
        })
    }
}

/// Why an update cannot be requested.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    /// The request file could not be written.
    #[error("cannot write the update request: {0}")]
    Io(String),
}

#[derive(Debug)]
struct Cached {
    at: Instant,
    checked_at: OffsetDateTime,
    result: Result<Vec<Release>, String>,
}

/// Releases, channel and update jobs (ADR-0079).
pub struct Updates {
    config: Option<UpdatesConfig>,
    store: Arc<dyn UpdateStore>,
    current: String,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
    cache: tokio::sync::Mutex<Option<Cached>>,
    requests: tokio::sync::Mutex<()>,
}

impl fmt::Debug for Updates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updates")
            .field("config", &self.config)
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

impl Updates {
    /// Updates with the given section (`None`: not available) and the running version.
    #[must_use]
    pub fn new(config: Option<UpdatesConfig>, store: Arc<dyn UpdateStore>) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            config,
            store,
            current: opngw_core::VERSION.to_owned(),
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
            cache: tokio::sync::Mutex::new(None),
            requests: tokio::sync::Mutex::new(()),
        }
    }

    /// Pretends another running version (tests).
    #[must_use]
    pub fn with_current(mut self, version: &str) -> Self {
        version.clone_into(&mut self.current);
        self
    }

    /// Whether an updater is configured (`[updates]`).
    #[must_use]
    pub const fn available(&self) -> bool {
        self.config.is_some()
    }

    /// The running version.
    #[must_use]
    pub fn current(&self) -> &str {
        &self.current
    }

    /// The running version, parsed (`0.0.0` if it is none).
    #[must_use]
    pub fn current_version(&self) -> Version {
        Version::parse(&self.current).unwrap_or(Version {
            major: 0,
            minor: 0,
            patch: 0,
            pre: Vec::new(),
        })
    }

    /// The release channel (`final` until one is chosen).
    ///
    /// # Errors
    ///
    /// Store failures.
    pub async fn channel(&self) -> StoreResult<Channel> {
        Ok(self
            .store
            .update_channel()
            .await?
            .as_deref()
            .and_then(Channel::parse)
            .unwrap_or_default())
    }

    /// The store of the channel and of the audit records.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn UpdateStore> {
        &self.store
    }

    /// Serializes requests: at most one is checked and written at a time.
    pub async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.requests.lock().await
    }

    /// Every published release (cached for ten minutes) and when the list was fetched; `Err`
    /// when GitHub cannot be reached. Without `[updates]` the list is empty.
    pub async fn releases(&self) -> (Result<Vec<Release>, String>, Option<OffsetDateTime>) {
        let Some(config) = &self.config else {
            return (Ok(Vec::new()), None);
        };
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref() {
            let ttl = if cached.result.is_ok() {
                CACHE
            } else {
                ERROR_CACHE
            };
            if cached.at.elapsed() < ttl {
                return (cached.result.clone(), Some(cached.checked_at));
            }
        }
        let result = self.fetch(config.releases_url.as_str()).await;
        if let Err(error) = &result {
            tracing::warn!(%error, "cannot list the releases of opngw");
        }
        let checked_at = crate::clock::now();
        *cache = Some(Cached {
            at: Instant::now(),
            checked_at,
            result: result.clone(),
        });
        (result, Some(checked_at))
    }

    /// Forgets the cached release list so the next [`Self::releases`] asks GitHub again (the
    /// "Check now" of the consoles and the app); a list fetched in the last 30 seconds is kept,
    /// a failed attempt never.
    pub async fn forget_releases(&self) {
        let mut cache = self.cache.lock().await;
        if cache
            .as_ref()
            .is_some_and(|c| c.result.is_err() || c.at.elapsed() >= MIN_CHECK)
        {
            *cache = None;
        }
    }

    async fn fetch(&self, url: &str) -> Result<Vec<Release>, String> {
        let separator = if url.contains('?') { '&' } else { '?' };
        let request = Request::get(format!("{url}{separator}per_page=50"))
            .header(header::ACCEPT, "application/vnd.github+json")
            .header(header::USER_AGENT, format!("opngw/{}", self.current))
            .header("x-github-api-version", "2022-11-28")
            .body(Full::default())
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "GitHub did not answer in time".to_owned())?
            .map_err(|e| format!("GitHub cannot be reached: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), 8 * 1024 * 1024)
            .collect()
            .await
            .map_err(|e| format!("GitHub: {e}"))?
            .to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            let message = value["message"].as_str().unwrap_or("request failed");
            return Err(format!(
                "GitHub answered HTTP {}: {message}",
                status.as_u16()
            ));
        }
        if !value.is_array() {
            return Err("GitHub answered without a list of releases".into());
        }
        Ok(parse_releases(&value))
    }

    fn dir(&self) -> Option<&Path> {
        self.config.as_ref().map(|c| c.dir.as_path())
    }

    /// The current or last update job, with the end of its log; `None` if there was none.
    #[must_use]
    pub fn job(&self) -> Option<Job> {
        let dir = self.dir()?;
        let read = |name: &str| {
            std::fs::read(dir.join(name))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .and_then(|value| Job::from_file(&value))
        };
        let request = read("request.json");
        let status = read("status.json");
        match (request, status) {
            // Not picked up yet.
            (Some(mut request), status) if status.as_ref().is_none_or(|s| s.id != request.id) => {
                request.state = JobState::Pending;
                Some(request)
            }
            (_, Some(mut status)) => {
                status.log = tail(&dir.join("log.txt"), LOG_LINES);
                Some(status)
            }
            (_, None) => None,
        }
    }

    /// Writes the request file for the updater and returns the pending job.
    ///
    /// # Errors
    ///
    /// The directory is not writable.
    pub fn write_request(
        &self,
        version: &str,
        channel: Channel,
        requested_by: &str,
    ) -> Result<Job, RequestError> {
        let dir = self
            .dir()
            .ok_or_else(|| RequestError::Io("updates are not configured".into()))?;
        let job = Job {
            id: uuid::Uuid::now_v7().to_string(),
            version: version.to_owned(),
            channel: Some(channel),
            state: JobState::Pending,
            requested_by: Some(requested_by.to_owned()),
            requested_at: Some(crate::clock::now()),
            started_at: None,
            finished_at: None,
            message: None,
            log: String::new(),
        };
        let body = serde_json::json!({
            "id": job.id,
            "version": job.version,
            "channel": channel.as_str(),
            "requested_by": requested_by,
            "requested_at": job.requested_at.and_then(|t| t.format(&Rfc3339).ok()),
        });
        let temporary: PathBuf = dir.join(".request.json.tmp");
        std::fs::write(&temporary, format!("{body}\n"))
            .and_then(|()| std::fs::rename(&temporary, dir.join("request.json")))
            .map_err(|e| RequestError::Io(format!("{}: {e}", dir.display())))?;
        Ok(job)
    }
}

/// The last `lines` lines of a file (empty if it cannot be read).
fn tail(path: &Path, lines: usize) -> String {
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let length = file.metadata().map_or(0, |m| m.len());
    let start = length.saturating_sub(LOG_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut kept: Vec<&str> = text.lines().rev().take(lines).collect();
    // A line cut by the byte limit is left out.
    if start > 0 && kept.len() == text.lines().count() {
        kept.pop();
    }
    kept.reverse();
    kept.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn versions_parse() {
        assert_eq!(v("v0.1.10").to_string(), "0.1.10");
        assert_eq!(v("0.2.0-beta.1").to_string(), "0.2.0-beta.1");
        assert_eq!(v("1.0.0+build.5").to_string(), "1.0.0");
        assert!(v("0.2.0-beta.1").is_prerelease());
        assert!(!v("0.2.0").is_prerelease());
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "a.b.c",
            "1.2.3-",
            "1.2.3-beta..1",
            "1.2.3-ß",
            "main",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn versions_order_like_semver() {
        // Precedence example of semver.org §11, plus releases around it.
        let ordered = [
            "0.1.9",
            "0.1.10",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1-beta.1",
            "1.0.1",
            "1.10.0",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("v1.0.0").cmp(&v("1.0.0")), Ordering::Equal);
    }

    fn github(releases: &[(&str, bool, bool)]) -> Value {
        Value::Array(
            releases
                .iter()
                .map(|(tag, prerelease, draft)| {
                    serde_json::json!({
                        "tag_name": tag, "name": format!("opngw {tag}"), "body": "notes",
                        "draft": draft, "prerelease": prerelease,
                        "published_at": "2026-12-01T10:00:00Z",
                        "html_url": format!("https://github.com/benouarets-dev/opngw/releases/tag/{tag}"),
                    })
                })
                .collect(),
        )
    }

    #[test]
    fn channels_select_their_releases() {
        let releases = parse_releases(&github(&[
            ("v0.2.0-beta.2", true, false),
            ("v0.1.11", false, false),
            ("v0.3.0", false, true),
            ("v0.2.0-beta.10", true, false),
            ("nightly", true, false),
            ("v0.1.10", false, false),
            // Tagged as a prerelease without the flag: still a prerelease.
            ("v0.2.0-rc.1", false, false),
        ]));
        let names = |channel| {
            channel_releases(&releases, channel)
                .into_iter()
                .map(|r| r.version)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(Channel::Final), ["0.1.11", "0.1.10"]);
        assert_eq!(
            names(Channel::Beta),
            [
                "0.2.0-rc.1",
                "0.2.0-beta.10",
                "0.2.0-beta.2",
                "0.1.11",
                "0.1.10"
            ]
        );
        let first = &channel_releases(&releases, Channel::Final)[0];
        assert_eq!(first.name, "opngw v0.1.11");
        assert_eq!(first.notes, "notes");
        assert!(first.published_at.is_some());
    }

    #[test]
    fn tail_keeps_the_last_lines() {
        let dir = std::env::temp_dir().join(format!("opngw-tail-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("log.txt");
        let text = (1..=500)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&file, text).unwrap();
        let tail = tail(&file, 3);
        assert_eq!(tail, "line 498\nline 499\nline 500");
        assert_eq!(super::tail(&dir.join("missing"), 3), "");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
