//! Local leaked-password hash lists for sign-in protection (PLAN §5.8, M11).
//!
//! Reads one or more line-delimited SHA-1 (HIBP Pwned Passwords) or SHA-256 hex files placed on
//! the gateway node, merges them into a compact sorted [`opngw_waf::leaked::HashList`], and
//! reloads changed files every minute without restarting the gateway. Zero third-party network
//! calls per request.

use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use opngw_waf::leaked::HashList;
use tokio::sync::watch;

/// How often configured hash files are checked for changes.
const RELOAD_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Loaded {
    files: Vec<(PathBuf, Option<SystemTime>)>,
    hashes: HashList,
}

/// Local leaked-credential hash store with lock-free lookup and background reload.
#[derive(Debug)]
pub struct LeakedStore {
    loaded: ArcSwap<Loaded>,
}

/// Error opening or parsing a local leaked-credential hash list.
#[derive(Debug, thiserror::Error)]
#[error("leaked-credential hash list {path}: {message}")]
pub struct LeakedError {
    path: String,
    message: String,
}

fn load_files(paths: &[PathBuf]) -> Result<Loaded, LeakedError> {
    let mut hashes = HashList::default();
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let error = |message: String| LeakedError {
            path: path.display().to_string(),
            message,
        };
        let modified = std::fs::metadata(path)
            .map_err(|e| error(e.to_string()))?
            .modified()
            .ok();
        let file = File::open(path).map_err(|e| error(e.to_string()))?;
        hashes
            .parse(BufReader::new(file))
            .map_err(|e| error(e.to_string()))?;
        files.push((path.clone(), modified));
    }
    hashes.finish();
    Ok(Loaded { files, hashes })
}

impl LeakedStore {
    /// Opens and indexes all hash list files.
    ///
    /// # Errors
    ///
    /// Returns [`LeakedError`] if any file cannot be read or contains invalid lines.
    pub fn open(paths: &[PathBuf]) -> Result<Self, LeakedError> {
        let loaded = load_files(paths)?;
        tracing::info!(
            files = loaded.files.len(),
            entries = loaded.hashes.len(),
            "loaded local leaked-credential hash list"
        );
        Ok(Self {
            loaded: ArcSwap::from_pointee(loaded),
        })
    }

    /// Creates an in-memory store from an already parsed [`HashList`] (for tests).
    #[must_use]
    pub fn from_list(mut hashes: HashList) -> Self {
        hashes.finish();
        Self {
            loaded: ArcSwap::from_pointee(Loaded {
                files: Vec::new(),
                hashes,
            }),
        }
    }

    /// Checks a form or JSON sign-in body against the loaded hash list.
    #[must_use]
    pub fn check_body(
        &self,
        body: &opngw_waf::managed::Body<'_>,
        fields: &[String],
    ) -> Option<String> {
        let loaded = self.loaded.load();
        opngw_waf::leaked::check_body(&loaded.hashes, body, fields)
    }

    /// Checks a decoded HTTP Basic `user:password` string against the loaded hash list.
    #[must_use]
    pub fn check_basic_password(&self, decoded_credentials: &str) -> Option<&'static str> {
        let loaded = self.loaded.load();
        opngw_waf::leaked::check_basic_password(&loaded.hashes, decoded_credentials)
    }

    /// Reloads the configured files whenever any file's modification time changed.
    pub fn reload_if_changed(&self) {
        let current = self.loaded.load();
        if current.files.is_empty() {
            return;
        }
        let changed = current
            .files
            .iter()
            .any(|(path, mtime)| std::fs::metadata(path).and_then(|m| m.modified()).ok() != *mtime);
        if !changed {
            return;
        }
        let paths: Vec<PathBuf> = current.files.iter().map(|(p, _)| p.clone()).collect();
        match load_files(&paths) {
            Ok(fresh) => {
                tracing::info!(
                    files = fresh.files.len(),
                    entries = fresh.hashes.len(),
                    "reloaded local leaked-credential hash list"
                );
                self.loaded.store(Arc::new(fresh));
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to reload leaked-credential hash list; keeping previous index");
            }
        }
    }

    /// Periodically reloads changed files until `stop` fires.
    pub async fn watch(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(RELOAD_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let store = Arc::clone(&self);
                    let _ = tokio::task::spawn_blocking(move || store.reload_if_changed()).await;
                }
                _ = stop.changed() => break,
            }
        }
    }

    /// Number of digests currently indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.loaded.load().hashes.len()
    }

    /// Whether the index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.loaded.load().hashes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_checks_and_reloads_modified_hash_file() {
        let dir = std::env::temp_dir().join(format!("opngw-leaked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pwned.txt");
        // SHA-1("password")
        std::fs::write(&file, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n").unwrap();

        let store = LeakedStore::open(std::slice::from_ref(&file)).unwrap();
        assert_eq!(store.len(), 1);
        let body = opngw_waf::managed::Body::Form("user=a&password=password");
        assert_eq!(
            store.check_body(&body, &[]),
            Some("body:password".to_owned())
        );
        let body2 = opngw_waf::managed::Body::Form("user=a&password=hunter2");
        assert_eq!(store.check_body(&body2, &[]), None);

        // Append SHA-256("hunter2") and force reload check.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(
            &file,
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n\
             f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7\n",
        )
        .unwrap();
        // Touch mtime if filesystem has coarse 1s granularity.
        let mut current = store.loaded.load().files.clone();
        current[0].1 = None;
        store.loaded.store(Arc::new(Loaded {
            files: current,
            hashes: HashList::default(),
        }));
        store.reload_if_changed();
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.check_body(&body2, &[]),
            Some("body:password".to_owned())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
