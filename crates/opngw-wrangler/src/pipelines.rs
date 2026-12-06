//! Pipelines (Wrangler's `pipelines`, ADR-0136 §1): each pipeline becomes a `kind: queue`
//! resource `pipeline-<pipeline>` under a binding the entry module hides
//! (`__pipeline_<binding>`), consumed by the Worker itself in batches of up to 100 records or
//! 30 s; one `kind: bucket` resource `pipelines` (hidden binding `__pipelines`) receives every
//! pipeline's batches as gzip NDJSON files. `OPNGW_PIPELINES` tells the runner which is which.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{Out, label};

/// Pipelines of one Worker.
const MAX_PIPELINES: usize = 8;
/// The hidden binding of the bucket that receives the files.
pub(crate) const BUCKET_BINDING: &str = "__pipelines";

/// One `pipelines[]` entry, translated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pipeline {
    /// The binding (`env.<binding>.send(records)`).
    pub binding: String,
    /// Where it was declared.
    pub path: String,
    /// The pipeline (or stream) as a label: the files' first path segment.
    pub name: String,
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.to_ascii_uppercase().starts_with("OPNGW")
}

/// The `pipelines` of every level (the top's first, then each environment's that adds a binding).
#[allow(clippy::too_many_lines)] // one check after the other
pub(crate) fn pipelines(config: &Map<String, Value>, out: &mut Out) -> Vec<Pipeline> {
    let mut levels = vec![(String::new(), config)];
    for (env_name, section) in config
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(section) = section.as_object() {
            levels.push((format!("env.{env_name}."), section));
        }
    }
    let mut found: Vec<Pipeline> = Vec::new();
    for (at, level) in levels {
        let mut here = BTreeSet::new();
        for (i, p) in level
            .get("pipelines")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let path = format!("{at}pipelines[{i}]");
            let Some(binding) = p
                .get("binding")
                .and_then(Value::as_str)
                .filter(|b| identifier(b))
                .map(str::to_owned)
            else {
                out.error(
                    format!("{path}.binding"),
                    "invalid_config",
                    "a binding name of letters, digits and _ (at most 48, not starting with a digit or OPNGW)",
                );
                continue;
            };
            let pipeline = p
                .get("pipeline")
                .and_then(Value::as_str)
                .map_or_else(String::new, label);
            if pipeline.is_empty() || pipeline.len() > 54 {
                out.error(
                    format!("{path}.pipeline"),
                    "invalid_config",
                    "a pipeline binding needs pipeline: a name or id that is at most 54 characters as a label",
                );
                continue;
            }
            if !here.insert(binding.clone()) {
                out.error(
                    path,
                    "binding_conflict",
                    format!("binding name {binding} is used twice"),
                );
                continue;
            }
            if found.iter().any(|f| f.binding == binding) {
                continue;
            }
            if found.len() == MAX_PIPELINES {
                out.error(
                    path,
                    "too_many",
                    format!("at most {MAX_PIPELINES} pipelines"),
                );
                break;
            }
            found.push(Pipeline {
                binding,
                path,
                name: pipeline,
            });
        }
    }
    found
}

/// Adds the pipelines' queues and the shared bucket; returns `OPNGW_PIPELINES` and the queue
/// consumers of the Worker.
pub(crate) fn pipeline_resources(
    list: &[Pipeline],
    resources: &mut BTreeMap<String, Value>,
    taken: &mut BTreeSet<String>,
    out: &mut Out,
) -> Option<(String, Vec<Value>)> {
    if list.is_empty() {
        return None;
    }
    let mut bucket = "pipelines".to_owned();
    let mut n = 2;
    while taken.contains(&bucket) || resources.contains_key(&bucket) {
        bucket = format!("pipelines-{n}");
        n += 1;
    }
    let mut config = Map::new();
    let mut consumers = Vec::new();
    for p in list {
        let resource = format!("pipeline-{}", p.name);
        let queue = match resources.get(&resource) {
            Some(r)
                if r["kind"] == "queue"
                    && r["binding"]
                        .as_str()
                        .is_some_and(|b| b.starts_with("__pipeline_")) =>
            {
                r["binding"].as_str().unwrap_or_default().to_owned()
            }
            Some(_) => {
                out.error(
                    format!("{}.pipeline", p.path),
                    "binding_conflict",
                    format!("{resource} is the name of another resource"),
                );
                continue;
            }
            None if taken.contains(&resource) => {
                out.error(
                    format!("{}.pipeline", p.path),
                    "binding_conflict",
                    format!("{resource} is the name of a component or resource"),
                );
                continue;
            }
            None => {
                taken.insert(resource.clone());
                let queue = format!("__pipeline_{}", p.binding);
                resources.insert(
                    resource.clone(),
                    serde_json::json!({ "kind": "queue", "binding": queue }),
                );
                consumers.push(serde_json::json!({
                    "queue": resource,
                    "batch_size": 100,
                    "max_wait": "30s",
                    "retries": 5,
                }));
                queue
            }
        };
        config.insert(
            p.binding.clone(),
            serde_json::json!({
                "queue": queue,
                "resource": resource,
                "pipeline": p.name,
                "bucket": BUCKET_BINDING,
            }),
        );
    }
    if config.is_empty() {
        return None;
    }
    taken.insert(bucket.clone());
    resources.insert(
        bucket,
        serde_json::json!({ "kind": "bucket", "binding": BUCKET_BINDING }),
    );
    Some((Value::Object(config).to_string(), consumers))
}
