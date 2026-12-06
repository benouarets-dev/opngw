//! Dispatch namespaces (Wrangler's `dispatch_namespaces`, Workers for Platforms, ADR-0135 §2):
//! each namespace becomes a `kind: kv` resource `dispatch-<namespace>` that holds its user
//! Workers (uploaded through the control plane's dispatch API) under a binding the entry module
//! hides (`__dispatch_<binding>`); an `outbound` Worker becomes a `kind: service` resource
//! `dispatch-outbound-<service>`, hidden as well. `OPNGW_DISPATCH` tells the runner which
//! binding is which.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{COMPONENT, Out, label};

/// Parameters of an outbound Worker (Cloudflare allows a handful; opngw caps them).
const MAX_PARAMETERS: usize = 32;
/// Dispatch namespaces of one Worker.
const MAX_NAMESPACES: usize = 8;

/// One `dispatch_namespaces[]` entry, translated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dispatch {
    /// The binding (`env.<binding>.get(name)`).
    pub binding: String,
    /// Where it was declared.
    pub path: String,
    /// The namespace as a label: the resource is `dispatch-<namespace>`.
    pub namespace: String,
    /// `(service, environment)` of the outbound Worker.
    pub outbound: Option<(String, Option<String>)>,
    /// The outbound Worker's parameters.
    pub parameters: Vec<String>,
}

/// The binding hidden behind a dispatch namespace: its KV namespace.
pub(crate) fn kv_binding(binding: &str) -> String {
    format!("__dispatch_{binding}")
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.to_ascii_uppercase().starts_with("OPNGW")
}

/// The `dispatch_namespaces` of every level (the top's first, then each environment's that adds a
/// binding), checked.
#[allow(clippy::too_many_lines)] // one check after the other
pub(crate) fn dispatch_namespaces(config: &Map<String, Value>, out: &mut Out) -> Vec<Dispatch> {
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
    let mut found: Vec<Dispatch> = Vec::new();
    for (at, level) in levels {
        let mut here = BTreeSet::new();
        for (i, d) in level
            .get("dispatch_namespaces")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let path = format!("{at}dispatch_namespaces[{i}]");
            let text = |key: &str| d.get(key).and_then(Value::as_str).map(str::to_owned);
            let Some(binding) = text("binding").filter(|b| identifier(b)) else {
                out.error(
                    format!("{path}.binding"),
                    "invalid_config",
                    "a binding name of letters, digits and _ (at most 48, not starting with a digit or OPNGW)",
                );
                continue;
            };
            let namespace = text("namespace").map_or_else(String::new, |n| label(&n));
            if namespace.is_empty() || namespace.len() > 54 {
                out.error(
                    format!("{path}.namespace"),
                    "invalid_config",
                    "a dispatch namespace needs namespace: a name that is at most 54 characters as a label",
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
                // An environment's entry of a binding the top level has: the top's stays.
                continue;
            }
            let mut outbound = None;
            let mut parameters = Vec::new();
            match d.get("outbound") {
                None | Some(Value::Null) => {}
                Some(Value::Object(o)) => {
                    let service = o
                        .get("service")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(label);
                    let Some(service) = service else {
                        out.error(
                            format!("{path}.outbound.service"),
                            "invalid_config",
                            "an outbound Worker needs service",
                        );
                        continue;
                    };
                    let environment = o.get("environment").and_then(Value::as_str).map(label);
                    for (j, p) in o
                        .get("parameters")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .enumerate()
                    {
                        match p.as_str().filter(|p| identifier(p)) {
                            Some(p) if !parameters.iter().any(|q| q == p) => {
                                parameters.push(p.to_owned());
                            }
                            Some(_) => {}
                            None => out.error(
                                format!("{path}.outbound.parameters[{j}]"),
                                "invalid_config",
                                "a parameter name of letters, digits and _ (at most 48)",
                            ),
                        }
                    }
                    if parameters.len() > MAX_PARAMETERS {
                        out.error(
                            format!("{path}.outbound.parameters"),
                            "too_many",
                            format!("at most {MAX_PARAMETERS} parameters"),
                        );
                    }
                    outbound = Some((service, environment));
                }
                Some(_) => {
                    out.error(
                        format!("{path}.outbound"),
                        "invalid_config",
                        "outbound is { service, environment?, parameters? }",
                    );
                    continue;
                }
            }
            if found.len() == MAX_NAMESPACES {
                out.error(
                    path,
                    "too_many",
                    format!("at most {MAX_NAMESPACES} dispatch namespaces"),
                );
                break;
            }
            found.push(Dispatch {
                binding,
                path,
                namespace,
                outbound,
                parameters,
            });
        }
    }
    found
}

/// Adds the namespaces' KV resources and the outbound Workers' service resources; returns
/// `OPNGW_DISPATCH`.
pub(crate) fn dispatch_resources(
    list: &[Dispatch],
    resources: &mut BTreeMap<String, Value>,
    taken: &mut BTreeSet<String>,
    out: &mut Out,
) -> Option<String> {
    if list.is_empty() {
        return None;
    }
    let mut config = Map::new();
    let mut outbounds: BTreeMap<(String, Option<String>), String> = BTreeMap::new();
    for d in list {
        let resource = format!("dispatch-{}", d.namespace);
        // Two bindings of one namespace share its resource (and the first one's hidden binding).
        let kv = match resources.get(&resource) {
            Some(r)
                if r["kind"] == "kv"
                    && r["binding"]
                        .as_str()
                        .is_some_and(|b| b.starts_with("__dispatch_")) =>
            {
                r["binding"].as_str().unwrap_or_default().to_owned()
            }
            Some(_) => {
                out.error(
                    format!("{}.namespace", d.path),
                    "binding_conflict",
                    format!("{resource} is the name of another resource"),
                );
                continue;
            }
            None if taken.contains(&resource) => {
                out.error(
                    format!("{}.namespace", d.path),
                    "binding_conflict",
                    format!("{resource} is the name of a component or resource"),
                );
                continue;
            }
            None => {
                taken.insert(resource.clone());
                let kv = kv_binding(&d.binding);
                resources.insert(resource, serde_json::json!({ "kind": "kv", "binding": kv }));
                kv
            }
        };
        let mut entry = serde_json::json!({ "kv": kv, "namespace": d.namespace });
        if let Some(target) = &d.outbound {
            let name = if let Some(name) = outbounds.get(target) {
                name.clone()
            } else {
                let base = format!("dispatch-outbound-{}", target.0);
                let base: String = base.chars().take(60).collect();
                let base = base.trim_end_matches('-').to_owned();
                let mut name = base.clone();
                let mut n = 2;
                while taken.contains(&name) || resources.contains_key(&name) {
                    name = format!("{base}-{n}");
                    n += 1;
                }
                taken.insert(name.clone());
                let mut resource = serde_json::json!({ "kind": "service", "application": target.0, "component": COMPONENT });
                if let Some(environment) = &target.1 {
                    resource["environment"] = Value::from(environment.clone());
                }
                resources.insert(name.clone(), resource);
                outbounds.insert(target.clone(), name.clone());
                name
            };
            entry["outbound"] = Value::from(name);
            if !d.parameters.is_empty() {
                entry["parameters"] = Value::from(d.parameters.clone());
            }
        }
        config.insert(d.binding.clone(), entry);
    }
    (!config.is_empty()).then(|| Value::Object(config).to_string())
}
