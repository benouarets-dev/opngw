//! Bounded in-memory client-side script inventory and CSP violation aggregator per tenant (M11).
//!
//! Stores strictly sanitized URLs (no query strings, fragments, or userinfo) in RAM and answers
//! Sync `Queries` RPCs with `kind = "script_inventory"`.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use opngw_core::regional::{
    CspReportEntry, QueryFilter, ScriptInventoryEntry, ScriptInventorySnapshot,
};
use opngw_waf::scripts::{CspViolation, ObservedScript, is_source_allowed, script_host};

/// Maximum distinct scripts retained per tenant in memory.
pub const MAX_SCRIPTS_PER_TENANT: usize = 500;
/// Maximum distinct CSP violations retained per tenant in memory.
pub const MAX_VIOLATIONS_PER_TENANT: usize = 200;
/// Maximum tenants tracked on one gateway.
const MAX_TENANTS: usize = 512;

#[derive(Debug, Default)]
struct TenantInventory {
    scripts: HashMap<(String, String), ScriptEntry>,
    violations: HashMap<(String, String, String, String), ViolationEntry>,
}

#[derive(Debug)]
struct ScriptEntry {
    script_host: String,
    approved: bool,
    integrity: BTreeSet<String>,
    pages: BTreeSet<String>,
    hits: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
}

#[derive(Debug)]
struct ViolationEntry {
    source_file: String,
    line_number: u32,
    count: u64,
    last_seen_ms: i64,
}

/// Bounded in-memory script inventory and CSP violation tracker.
#[derive(Debug, Default)]
pub struct ScriptInventory {
    tenants: Mutex<HashMap<String, TenantInventory>>,
}

impl ScriptInventory {
    /// Records external `<script>` references observed in an HTML response.
    /// Returns the number of unapproved script occurrences seen on this page.
    pub fn record_html_scripts(
        &self,
        tenant: &str,
        host: &str,
        page_path: &str,
        scripts: &[ObservedScript],
        allowed_sources: &[String],
        at_ms: i64,
    ) -> usize {
        if scripts.is_empty() {
            return 0;
        }
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if !tenants.contains_key(tenant) && tenants.len() >= MAX_TENANTS {
            return 0;
        }
        let inv = tenants.entry(tenant.to_owned()).or_default();
        let mut unapproved = 0usize;
        for s in scripts {
            let approved = is_source_allowed(&s.url, host, allowed_sources);
            if !approved {
                unapproved += 1;
            }
            let key = (host.to_owned(), s.url.clone());
            if !inv.scripts.contains_key(&key) && inv.scripts.len() >= MAX_SCRIPTS_PER_TENANT {
                continue;
            }
            let entry = inv.scripts.entry(key).or_insert_with(|| ScriptEntry {
                script_host: script_host(&s.url).unwrap_or_default(),
                approved,
                integrity: BTreeSet::new(),
                pages: BTreeSet::new(),
                hits: 0,
                first_seen_ms: at_ms,
                last_seen_ms: at_ms,
            });
            entry.approved = approved;
            entry.hits = entry.hits.saturating_add(1);
            entry.first_seen_ms = entry.first_seen_ms.min(at_ms);
            entry.last_seen_ms = entry.last_seen_ms.max(at_ms);
            if let Some(sri) = &s.integrity
                && entry.integrity.len() < 4
            {
                entry.integrity.insert(sri.clone());
            }
            if !page_path.is_empty() && entry.pages.len() < 8 {
                entry.pages.insert(page_path.to_owned());
            }
        }
        unapproved
    }

    /// Records parsed CSP violation reports from `/.well-known/opngw/csp-report`.
    /// Returns the count of unapproved violations recorded.
    pub fn record_csp_violations(
        &self,
        tenant: &str,
        host: &str,
        violations: &[CspViolation],
        allowed_sources: &[String],
        at_ms: i64,
    ) -> usize {
        if violations.is_empty() {
            return 0;
        }
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if !tenants.contains_key(tenant) && tenants.len() >= MAX_TENANTS {
            return 0;
        }
        let inv = tenants.entry(tenant.to_owned()).or_default();
        let mut unapproved = 0usize;
        for v in violations {
            let approved = !v.blocked_uri.is_empty()
                && is_source_allowed(&v.blocked_uri, host, allowed_sources);
            if !approved {
                unapproved += 1;
            }
            let key = (
                host.to_owned(),
                v.document_uri.clone(),
                v.directive.clone(),
                v.blocked_uri.clone(),
            );
            if inv.violations.contains_key(&key) || inv.violations.len() < MAX_VIOLATIONS_PER_TENANT
            {
                let entry = inv.violations.entry(key).or_insert_with(|| ViolationEntry {
                    source_file: v.source_file.clone(),
                    line_number: v.line_number,
                    count: 0,
                    last_seen_ms: at_ms,
                });
                entry.count = entry.count.saturating_add(1);
                entry.last_seen_ms = entry.last_seen_ms.max(at_ms);
            }
            // Also reflect blocked script URLs directly in the script inventory.
            if !v.blocked_uri.is_empty() && v.directive.starts_with("script") {
                let skey = (host.to_owned(), v.blocked_uri.clone());
                if inv.scripts.contains_key(&skey) || inv.scripts.len() < MAX_SCRIPTS_PER_TENANT {
                    let sentry = inv.scripts.entry(skey).or_insert_with(|| ScriptEntry {
                        script_host: script_host(&v.blocked_uri).unwrap_or_default(),
                        approved,
                        integrity: BTreeSet::new(),
                        pages: BTreeSet::new(),
                        hits: 0,
                        first_seen_ms: at_ms,
                        last_seen_ms: at_ms,
                    });
                    sentry.approved = approved;
                    sentry.hits = sentry.hits.saturating_add(1);
                    sentry.last_seen_ms = sentry.last_seen_ms.max(at_ms);
                }
            }
        }
        unapproved
    }

    /// Returns script inventory and CSP violations for `tenant` (up to `filter.limit`).
    #[must_use]
    pub fn query(&self, tenant: &str, filter: &QueryFilter) -> ScriptInventorySnapshot {
        let limit = filter.limit.clamp(1, MAX_SCRIPTS_PER_TENANT);
        let tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(inv) = tenants.get(tenant) else {
            return ScriptInventorySnapshot::default();
        };
        let mut scripts: Vec<ScriptInventoryEntry> = inv
            .scripts
            .iter()
            .map(|((host, url), e)| ScriptInventoryEntry {
                host: host.clone(),
                url: url.clone(),
                script_host: e.script_host.clone(),
                approved: e.approved,
                integrity: e.integrity.iter().cloned().collect(),
                pages: e.pages.iter().cloned().collect(),
                hits: e.hits,
                first_seen_ms: e.first_seen_ms,
                last_seen_ms: e.last_seen_ms,
            })
            .collect();
        scripts.sort_by(|a, b| {
            a.approved
                .cmp(&b.approved)
                .then_with(|| b.hits.cmp(&a.hits))
                .then_with(|| a.url.cmp(&b.url))
        });
        scripts.truncate(limit);

        let mut violations: Vec<CspReportEntry> = inv
            .violations
            .iter()
            .map(|((host, doc, dir, blocked), e)| CspReportEntry {
                host: host.clone(),
                document_uri: doc.clone(),
                directive: dir.clone(),
                blocked_uri: blocked.clone(),
                source_file: e.source_file.clone(),
                line_number: e.line_number,
                count: e.count,
                last_seen_ms: e.last_seen_ms,
            })
            .collect();
        violations.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
        });
        violations.truncate(limit.min(MAX_VIOLATIONS_PER_TENANT));

        ScriptInventorySnapshot {
            scripts,
            violations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_html_scripts_and_csp_violations_per_tenant() {
        let inv = ScriptInventory::default();
        let allowed = vec!["self".into(), "https://cdn.example.com".into()];
        let unapproved = inv.record_html_scripts(
            "t1",
            "shop.example",
            "/checkout",
            &[
                ObservedScript {
                    url: "https://cdn.example.com/app.js".into(),
                    integrity: Some("sha384-ok".into()),
                },
                ObservedScript {
                    url: "https://evil.example/skim.js".into(),
                    integrity: None,
                },
            ],
            &allowed,
            1_000,
        );
        assert_eq!(unapproved, 1);

        let v_unapproved = inv.record_csp_violations(
            "t1",
            "shop.example",
            &[CspViolation {
                document_uri: "https://shop.example/checkout".into(),
                directive: "script-src-elem".into(),
                blocked_uri: "https://evil.example/skim.js".into(),
                source_file: "https://shop.example/checkout".into(),
                line_number: 9,
            }],
            &allowed,
            2_000,
        );
        assert_eq!(v_unapproved, 1);

        let snap = inv.query(
            "t1",
            &QueryFilter {
                limit: 50,
                ..QueryFilter::default()
            },
        );
        assert_eq!(snap.scripts.len(), 2);
        // Unapproved sorted first.
        assert!(!snap.scripts[0].approved);
        assert_eq!(snap.scripts[0].url, "https://evil.example/skim.js");
        assert_eq!(snap.scripts[0].hits, 2);
        assert!(snap.scripts[1].approved);
        assert_eq!(snap.violations.len(), 1);
        assert_eq!(snap.violations[0].count, 1);
    }
}
