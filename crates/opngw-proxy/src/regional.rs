//! Logs of tenants pinned to this gateway's data region (ADR-0042): traffic records and security
//! events stay here instead of going to the control plane. One JSON Lines file per tenant, kind and
//! UTC day under `<state_dir>/logs`; requests append to a buffer that is written every second.
//! The control plane reads them over the sync API's query stream.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use opngw_core::ratelimit::QuotaPeriod;
use opngw_core::regional::{EventLine, QueryFilter, TrafficLine};
use opngw_core::snapshot::RegionalRetention;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Lines buffered at most between two writes; more are dropped and counted.
const MAX_PENDING: usize = 100_000;
/// Retention without a value from the snapshot (PLAN §8.2 defaults).
const DEFAULT_DAYS: (u16, u16) = (14, 90);

/// Kind of record, also the directory name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Traffic records.
    Traffic,
    /// Security events.
    SecurityEvents,
}

impl Kind {
    const fn dir(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::SecurityEvents => "security_events",
        }
    }

    /// The kind named in a query.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "traffic" => Some(Self::Traffic),
            "security_events" => Some(Self::SecurityEvents),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct State {
    pending: Vec<(String, Kind, String, String)>,
    dropped: u64,
    last_id: i64,
    retention: HashMap<String, (u16, u16)>,
}

/// The regional log store of this gateway.
#[derive(Debug)]
pub struct RegionalLogs {
    dir: PathBuf,
    state: Mutex<State>,
}

/// Tenant ids are UUIDs; anything else never becomes a path.
fn valid_tenant(tenant: &str) -> bool {
    !tenant.is_empty()
        && tenant.len() <= 64
        && tenant.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn day_of(at_ms: i64) -> String {
    let secs = u64::try_from(at_ms.div_euclid(1000)).unwrap_or(0);
    QuotaPeriod::Day.current(secs).0
}

impl RegionalLogs {
    /// The store in `dir` (created on the first write).
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new id, increasing on this gateway (microseconds, so ids stay increasing across restarts).
    fn next_id(state: &mut State, at_ms: i64) -> i64 {
        let id = (at_ms.saturating_mul(1000)).max(state.last_id + 1);
        state.last_id = id;
        id
    }

    fn push(&self, tenant: &str, kind: Kind, at_ms: i64, line: impl FnOnce(i64) -> String) {
        if !valid_tenant(tenant) {
            return;
        }
        let mut state = self.lock();
        if state.pending.len() >= MAX_PENDING {
            state.dropped += 1;
            return;
        }
        let id = Self::next_id(&mut state, at_ms);
        let text = line(id);
        state
            .pending
            .push((tenant.to_owned(), kind, day_of(at_ms), text));
    }

    /// Keeps a traffic record (its `id` is assigned here).
    pub fn push_traffic(&self, tenant: &str, mut record: TrafficLine) {
        let at_ms = record.at_ms;
        self.push(tenant, Kind::Traffic, at_ms, |id| {
            record.id = id;
            serde_json::to_string(&record).unwrap_or_default()
        });
    }

    /// Keeps a security event (its `id` is assigned here).
    pub fn push_event(&self, tenant: &str, mut event: EventLine) {
        let at_ms = event.at_ms;
        self.push(tenant, Kind::SecurityEvents, at_ms, |id| {
            event.id = id;
            serde_json::to_string(&event).unwrap_or_default()
        });
    }

    fn file(&self, tenant: &str, kind: Kind, day: &str) -> PathBuf {
        self.dir
            .join(tenant)
            .join(kind.dir())
            .join(format!("{day}.jsonl"))
    }

    /// Writes the buffered lines; returns how many were dropped since the last write.
    ///
    /// # Errors
    ///
    /// Returns an error if a file cannot be written (the lines are kept for the next attempt).
    pub fn flush(&self) -> std::io::Result<u64> {
        let (pending, dropped) = {
            let mut state = self.lock();
            (
                std::mem::take(&mut state.pending),
                std::mem::take(&mut state.dropped),
            )
        };
        let mut files: HashMap<PathBuf, String> = HashMap::new();
        for (tenant, kind, day, line) in &pending {
            let text = files.entry(self.file(tenant, *kind, day)).or_default();
            text.push_str(line);
            text.push('\n');
        }
        for (path, text) in &files {
            let written = path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                })
                .and_then(|mut file| file.write_all(text.as_bytes()));
            if let Err(err) = written {
                let mut state = self.lock();
                let mut kept = pending;
                kept.append(&mut state.pending);
                state.pending = kept;
                return Err(err);
            }
        }
        Ok(dropped)
    }

    /// Day files of a tenant and kind, newest first.
    fn days(&self, tenant: &str, kind: Kind) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(self.dir.join(tenant).join(kind.dir())) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        files.sort();
        files.reverse();
        files
    }

    fn lines<T: DeserializeOwned>(path: &Path) -> Vec<T> {
        let Ok(file) = std::fs::File::open(path) else {
            return Vec::new();
        };
        std::io::BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect()
    }

    /// Matching records, newest first or (with `oldest_first`) oldest first after `after_id`.
    fn select<T: DeserializeOwned + Serialize>(
        &self,
        tenant: &str,
        kind: Kind,
        filter: &QueryFilter,
        stamp: impl Fn(&T) -> (i64, i64),
        keep: impl Fn(&T) -> bool,
    ) -> Vec<serde_json::Value> {
        let mut days = self.days(tenant, kind);
        if filter.oldest_first {
            days.reverse();
            // Ids are microseconds: days before the cursor's day hold nothing newer.
            if let Some(after) = filter.after_id {
                let first = day_of(after.div_euclid(1000));
                days.retain(|p| {
                    p.file_stem()
                        .is_some_and(|d| d.to_string_lossy().as_ref() >= first.as_str())
                });
            }
        }
        let mut found = Vec::new();
        for path in days {
            let mut lines: Vec<T> = Self::lines(&path);
            if !filter.oldest_first {
                lines.reverse();
            }
            for line in lines {
                let (id, at_ms) = stamp(&line);
                if filter.before_ms.is_some_and(|b| at_ms >= b)
                    || filter.after_id.is_some_and(|a| id <= a)
                    || !keep(&line)
                {
                    continue;
                }
                found.push(serde_json::to_value(&line).unwrap_or_default());
                if found.len() >= filter.limit {
                    return found;
                }
            }
        }
        found
    }

    /// The newest records of a tenant matching `filter` (written first).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid tenant id.
    pub fn query(
        &self,
        tenant: &str,
        kind: Kind,
        filter: &QueryFilter,
    ) -> Result<Vec<serde_json::Value>, String> {
        if !valid_tenant(tenant) {
            return Err("invalid tenant".into());
        }
        if let Err(err) = self.flush() {
            tracing::warn!(error = %err, "regional logs not written");
        }
        Ok(match kind {
            Kind::Traffic => self.select(
                tenant,
                kind,
                filter,
                |l: &TrafficLine| (l.id, l.at_ms),
                |l| filter.traffic(l),
            ),
            Kind::SecurityEvents => self.select(
                tenant,
                kind,
                filter,
                |l: &EventLine| (l.id, l.at_ms),
                |l| filter.event(l),
            ),
        })
    }

    /// Removes the traffic records of one credential; returns how many.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid tenant id or a file that cannot be rewritten.
    pub fn erase_credential(&self, tenant: &str, credential: &str) -> Result<u64, String> {
        if !valid_tenant(tenant) {
            return Err("invalid tenant".into());
        }
        self.flush().map_err(|e| e.to_string())?;
        let mut removed = 0;
        for path in self.days(tenant, Kind::Traffic) {
            let lines: Vec<TrafficLine> = Self::lines(&path);
            let kept: Vec<&TrafficLine> = lines
                .iter()
                .filter(|l| l.credential != credential)
                .collect();
            if kept.len() == lines.len() {
                continue;
            }
            removed += (lines.len() - kept.len()) as u64;
            let text: String = kept
                .iter()
                .filter_map(|l| serde_json::to_string(l).ok())
                .map(|l| l + "\n")
                .collect();
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, text)
                .and_then(|()| std::fs::rename(&tmp, &path))
                .map_err(|e| e.to_string())?;
        }
        Ok(removed)
    }

    /// Retention per tenant from the snapshot.
    pub fn set_retention(&self, retention: &[RegionalRetention]) {
        self.lock().retention = retention
            .iter()
            .map(|r| (r.tenant.clone(), (r.traffic_days, r.security_event_days)))
            .collect();
    }

    /// Deletes day files older than each tenant's retention at `now` (Unix seconds); returns how
    /// many files were removed.
    pub fn prune(&self, now: u64) -> usize {
        let retention = self.lock().retention.clone();
        let Ok(tenants) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut removed = 0;
        for tenant in tenants.filter_map(Result::ok) {
            let name = tenant.file_name().to_string_lossy().into_owned();
            let (traffic, events) = retention.get(&name).copied().unwrap_or(DEFAULT_DAYS);
            for (kind, days) in [(Kind::Traffic, traffic), (Kind::SecurityEvents, events)] {
                let cutoff = now.saturating_sub(u64::from(days) * 86_400);
                let cutoff_day = QuotaPeriod::Day.current(cutoff).0;
                for path in self.days(&name, kind) {
                    let day = path
                        .file_stem()
                        .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
                    if day < cutoff_day && std::fs::remove_file(&path).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "0190d2a4-0000-7000-8000-000000000001";

    fn traffic(at_ms: i64, credential: &str, status: u16) -> TrafficLine {
        TrafficLine {
            id: 0,
            at_ms,
            request_id: format!("r{at_ms}"),
            route: "shop.example.com/orders".into(),
            version: String::new(),
            method: "GET".into(),
            status,
            duration_us: 1,
            auth: "api_key".into(),
            credential: credential.into(),
            client: "203.0.113.0/24".into(),
            upstream: String::new(),
        }
    }

    #[test]
    fn keeps_queries_erases_and_prunes() {
        let dir = std::env::temp_dir().join(format!("opngw-regional-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = RegionalLogs::new(dir.clone());
        let day = 86_400_000;
        logs.push_traffic(TENANT, traffic(10 * day, "k1", 200));
        logs.push_traffic(TENANT, traffic(20 * day, "k2", 500));
        logs.push_traffic(TENANT, traffic(20 * day + 1, "k1", 200));
        logs.push_traffic("../escape", traffic(20 * day, "k1", 200));
        logs.flush().unwrap();
        assert!(!dir.join("../escape").exists());

        let all = QueryFilter {
            limit: 10,
            ..QueryFilter::default()
        };
        let found = logs.query(TENANT, Kind::Traffic, &all).unwrap();
        let times: Vec<i64> = found.iter().map(|v| v["at_ms"].as_i64().unwrap()).collect();
        assert_eq!(times, [20 * day + 1, 20 * day, 10 * day], "newest first");
        let errors = QueryFilter {
            status: Some((500, 599)),
            ..all.clone()
        };
        assert_eq!(logs.query(TENANT, Kind::Traffic, &errors).unwrap().len(), 1);
        let page = QueryFilter {
            before_ms: Some(20 * day + 1),
            limit: 1,
            ..QueryFilter::default()
        };
        let next = logs.query(TENANT, Kind::Traffic, &page).unwrap();
        assert_eq!(next[0]["at_ms"], 20 * day);

        let export = QueryFilter {
            after_id: Some(found[2]["id"].as_i64().unwrap()),
            oldest_first: true,
            limit: 10,
            ..QueryFilter::default()
        };
        let times: Vec<i64> = logs
            .query(TENANT, Kind::Traffic, &export)
            .unwrap()
            .iter()
            .map(|v| v["at_ms"].as_i64().unwrap())
            .collect();
        assert_eq!(
            times,
            [20 * day, 20 * day + 1],
            "oldest first after the cursor"
        );

        assert_eq!(logs.erase_credential(TENANT, "k1").unwrap(), 2);
        assert_eq!(logs.query(TENANT, Kind::Traffic, &all).unwrap().len(), 1);

        // Day 10 is older than 14 days at day 30; day 20 is not.
        logs.set_retention(&[RegionalRetention {
            tenant: TENANT.into(),
            traffic_days: 14,
            security_event_days: 90,
        }]);
        assert_eq!(logs.prune(30 * 86_400), 1);
        assert_eq!(logs.query(TENANT, Kind::Traffic, &all).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
