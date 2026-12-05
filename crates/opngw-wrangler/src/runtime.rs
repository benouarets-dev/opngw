//! Bindings the runner provides itself (ADR-0122 §9, addendum 2026-12-05): version metadata,
//! rate limiting, Secrets Store secrets, Workers Analytics Engine datasets and mTLS
//! certificates, and Worker Loaders (ADR-0135). They become variables of the component
//! (`OPNGW_VERSION_METADATA`, `OPNGW_RATELIMITS`, `OPNGW_SECRETS_STORE`, `OPNGW_ANALYTICS`,
//! `OPNGW_MTLS`, `OPNGW_WORKER_LOADERS`), application secrets and, for datasets, SQLite
//! resources.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{Out, label};

/// What one configuration level (the top or an `env.<name>` section) declares.
#[derive(Debug, Default)]
pub(crate) struct RuntimeBindings {
    /// `version_metadata.binding`.
    pub version: Option<(String, String)>,
    /// `ratelimits[]`: binding → `{limit, period, namespace}`.
    pub ratelimits: BTreeMap<String, (Value, String)>,
    /// `secrets_store_secrets[]`: binding → the application secret's name.
    pub secrets_store: BTreeMap<String, (String, String)>,
    /// `analytics_engine_datasets[]`: binding → dataset.
    pub analytics: BTreeMap<String, (String, String)>,
    /// `mtls_certificates[]`: binding → certificate id.
    pub mtls: BTreeMap<String, (String, String)>,
    /// `worker_loaders[]`: binding → its path (ADR-0135 §1).
    pub loaders: BTreeMap<String, String>,
}

/// A binding name these bindings can have: an identifier of letters, digits and `_` (it is
/// part of variable names), not starting with `OPNGW`.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.to_ascii_uppercase().starts_with("OPNGW")
}

/// A secret name of a manifest: letters, digits, `-` and `_`, at most 64.
fn secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl RuntimeBindings {
    /// Every binding name with the path that declared it.
    pub fn names(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        out.extend(self.version.iter().cloned());
        for map in [&self.secrets_store, &self.analytics, &self.mtls] {
            out.extend(map.iter().map(|(n, (_, p))| (n.clone(), p.clone())));
        }
        out.extend(
            self.ratelimits
                .iter()
                .map(|(n, (_, p))| (n.clone(), p.clone())),
        );
        out.extend(self.loaders.iter().map(|(n, p)| (n.clone(), p.clone())));
        out
    }

    /// Adds `other`'s bindings that this one has no binding of that name for (an environment's
    /// section on top of the top level, as the other bindings).
    pub fn union(&mut self, other: Self) {
        if self.version.is_none() {
            self.version = other.version;
        }
        for (n, v) in other.ratelimits {
            self.ratelimits.entry(n).or_insert(v);
        }
        for (n, v) in other.secrets_store {
            self.secrets_store.entry(n).or_insert(v);
        }
        for (n, v) in other.analytics {
            self.analytics.entry(n).or_insert(v);
        }
        for (n, v) in other.mtls {
            self.mtls.entry(n).or_insert(v);
        }
        for (n, v) in other.loaders {
            self.loaders.entry(n).or_insert(v);
        }
    }

    /// The binding name hidden behind an Analytics Engine dataset: its SQLite database.
    pub fn analytics_database(binding: &str) -> String {
        format!("__analytics_{binding}")
    }

    /// The component's variables and secret references.
    pub fn env(&self) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let mut env = BTreeMap::new();
        let mut secrets = BTreeMap::new();
        if let Some((binding, _)) = &self.version {
            env.insert("OPNGW_VERSION_METADATA".to_owned(), binding.clone());
        }
        if !self.ratelimits.is_empty() {
            let map: Map<String, Value> = self
                .ratelimits
                .iter()
                .map(|(n, (v, _))| (n.clone(), v.clone()))
                .collect();
            env.insert(
                "OPNGW_RATELIMITS".to_owned(),
                Value::Object(map).to_string(),
            );
        }
        if !self.secrets_store.is_empty() {
            env.insert(
                "OPNGW_SECRETS_STORE".to_owned(),
                self.secrets_store
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(","),
            );
            for (binding, (secret, _)) in &self.secrets_store {
                secrets.insert(binding.clone(), secret.clone());
            }
        }
        if !self.analytics.is_empty() {
            let map: Map<String, Value> = self
                .analytics
                .iter()
                .map(|(n, (dataset, _))| {
                    (
                        n.clone(),
                        serde_json::json!({ "database": Self::analytics_database(n), "dataset": dataset }),
                    )
                })
                .collect();
            env.insert("OPNGW_ANALYTICS".to_owned(), Value::Object(map).to_string());
        }
        if !self.mtls.is_empty() {
            env.insert(
                "OPNGW_MTLS".to_owned(),
                self.mtls.keys().cloned().collect::<Vec<_>>().join(","),
            );
            for binding in self.mtls.keys() {
                let (cert, key) = mtls_secrets(binding);
                secrets.insert(format!("OPNGW_MTLS_{binding}_CERT"), cert);
                secrets.insert(format!("OPNGW_MTLS_{binding}_KEY"), key);
            }
        }
        if !self.loaders.is_empty() {
            env.insert(
                "OPNGW_WORKER_LOADERS".to_owned(),
                self.loaders.keys().cloned().collect::<Vec<_>>().join(","),
            );
        }
        (env, secrets)
    }

    /// The application secrets these bindings ask for, with their descriptions.
    pub fn secrets(&self, source: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (binding, (secret, path)) in &self.secrets_store {
            out.insert(
                secret.clone(),
                format!("Secrets Store secret of {binding} ({path} in {source})"),
            );
        }
        for (binding, (certificate, path)) in &self.mtls {
            let (cert, key) = mtls_secrets(binding);
            out.insert(
                cert,
                format!("PEM certificate chain of {binding} (mTLS certificate {certificate}, {path} in {source})"),
            );
            out.insert(
                key,
                format!("PEM private key of {binding} (mTLS certificate {certificate}, {path} in {source})"),
            );
        }
        out
    }
}

/// The application secrets of an mTLS binding: its certificate chain and its key.
fn mtls_secrets(binding: &str) -> (String, String) {
    (
        format!("{binding}_MTLS_CERT"),
        format!("{binding}_MTLS_KEY"),
    )
}

/// The runtime bindings of one level.
#[allow(clippy::too_many_lines)]
pub(crate) fn runtime_bindings(
    level: &Map<String, Value>,
    at: &str,
    out: &mut Out,
) -> RuntimeBindings {
    let mut found = RuntimeBindings::default();
    let list = |key: &str| -> Vec<(usize, Map<String, Value>)> {
        level
            .get(key)
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |a| {
                a.iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.as_object().map(|o| (i, o.clone())))
                    .collect()
            })
    };
    let text =
        |o: &Map<String, Value>, key: &str| o.get(key).and_then(Value::as_str).map(str::to_owned);
    let name_of = |o: &Map<String, Value>,
                   key: &str,
                   path: &str,
                   out: &mut Out|
     -> Option<String> {
        match text(o, key) {
            Some(n) if plain(&n) => Some(n),
            _ => {
                out.error(
                    format!("{path}.{key}"),
                    "invalid_config",
                    "a binding name of letters, digits and _ (at most 48, not starting with a digit or OPNGW)",
                );
                None
            }
        }
    };
    if let Some(v) = level.get("version_metadata") {
        let path = format!("{at}version_metadata");
        match v.as_object() {
            Some(o) => {
                if let Some(binding) = name_of(o, "binding", &path, out) {
                    found.version = Some((binding, path));
                }
            }
            None => out.error(path, "invalid_config", "version_metadata is { binding }"),
        }
    }
    for (i, r) in list("ratelimits") {
        let path = format!("{at}ratelimits[{i}]");
        let Some(name) = name_of(&r, "name", &path, out) else {
            continue;
        };
        let namespace = r.get("namespace_id").map_or_else(String::new, |n| {
            n.as_str().map_or_else(|| n.to_string(), str::to_owned)
        });
        let simple = r.get("simple").and_then(Value::as_object);
        let limit = simple
            .and_then(|s| s.get("limit"))
            .and_then(Value::as_u64)
            .filter(|l| *l > 0);
        let period = simple.and_then(|s| s.get("period")).and_then(Value::as_u64);
        match (limit, period) {
            (Some(limit), Some(period @ (10 | 60))) => {
                found.ratelimits.insert(
                    name,
                    (
                        serde_json::json!({ "limit": limit, "period": period, "namespace": namespace }),
                        path,
                    ),
                );
            }
            (Some(_), Some(_)) => out.error(
                format!("{path}.simple.period"),
                "invalid_config",
                "the period is 10 or 60 seconds, as Cloudflare's",
            ),
            _ => out.error(
                format!("{path}.simple"),
                "invalid_config",
                "a rate limit needs simple: { limit (> 0), period (10 or 60) }",
            ),
        }
    }
    for (i, s) in list("secrets_store_secrets") {
        let path = format!("{at}secrets_store_secrets[{i}]");
        let Some(binding) = name_of(&s, "binding", &path, out) else {
            continue;
        };
        match text(&s, "secret_name") {
            Some(secret) if secret_name(&secret) => {
                found.secrets_store.insert(binding, (secret, path));
            }
            _ => out.error(
                format!("{path}.secret_name"),
                "invalid_config",
                "a secret name of letters, digits, - and _ (at most 64): the application secret it becomes",
            ),
        }
    }
    for (i, d) in list("analytics_engine_datasets") {
        let path = format!("{at}analytics_engine_datasets[{i}]");
        let Some(binding) = name_of(&d, "binding", &path, out) else {
            continue;
        };
        // Cloudflare's default dataset is the binding's name.
        let dataset = text(&d, "dataset").unwrap_or_else(|| binding.clone());
        if dataset.is_empty() || dataset.len() > 64 || dataset.contains('"') {
            out.error(
                format!("{path}.dataset"),
                "invalid_config",
                "a dataset name of at most 64 characters without \"",
            );
            continue;
        }
        found.analytics.insert(binding, (dataset, path));
    }
    for (i, m) in list("mtls_certificates") {
        let path = format!("{at}mtls_certificates[{i}]");
        let Some(binding) = name_of(&m, "binding", &path, out) else {
            continue;
        };
        if binding.len() > 54 {
            out.error(
                format!("{path}.binding"),
                "invalid_config",
                "at most 54 characters (the binding names its secrets <binding>_MTLS_CERT and _KEY)",
            );
            continue;
        }
        let certificate = text(&m, "certificate_id").unwrap_or_default();
        found.mtls.insert(binding, (certificate, path));
    }
    // Worker Loaders (ADR-0135 §1): workerd's own binding, one cache of loaded Workers each.
    for (i, l) in list("worker_loaders") {
        let path = format!("{at}worker_loaders[{i}]");
        if let Some(binding) = name_of(&l, "binding", &path, out) {
            found.loaders.insert(binding, path);
        }
    }
    found
}

/// The resources of the Analytics Engine datasets: one SQLite database per dataset, bound under
/// a name the entry module hides from `env`.
pub(crate) fn analytics_resources(runtime: &RuntimeBindings) -> Vec<(String, Value)> {
    runtime
        .analytics
        .iter()
        .map(|(binding, (dataset, _))| {
            (
                label(&format!("analytics-{dataset}")),
                serde_json::json!({ "kind": "sqlite", "binding": RuntimeBindings::analytics_database(binding) }),
            )
        })
        .collect()
}
