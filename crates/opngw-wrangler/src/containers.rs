//! Containers (Wrangler's `containers`, ADR-0136 §2 and its addendum): each entry names a Durable
//! Object class of the Worker whose instances get a container of `image`. They become
//! `OPNGW_CONTAINERS`, `{"<class>": {"image", "instance_type", "memory_mib", "cpu_millis",
//! "max_instances"}}`: the runner gives the class `ctx.container` and starts the containers in
//! the environment's network.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::Out;

/// Instances of one class when `max_instances` is not given.
const DEFAULT_INSTANCES: u64 = 10;
/// Instances of one class at most (the runner holds every instance).
pub(crate) const MAX_INSTANCES: u64 = 20;
/// Container classes of one Worker.
const MAX_CLASSES: usize = 8;

/// Cloudflare's instance types: memory in MiB and CPU in thousandths of a vCPU.
const INSTANCE_TYPES: [(&str, u64, u64); 8] = [
    ("lite", 256, 62),
    ("dev", 256, 62),
    ("basic", 1024, 250),
    ("standard", 4096, 500),
    ("standard-1", 4096, 500),
    ("standard-2", 6144, 1000),
    ("standard-3", 8192, 2000),
    ("standard-4", 12288, 4000),
];

/// Whether `image` looks like a Dockerfile or a build directory rather than an image reference.
fn build_path(image: &str) -> bool {
    image.starts_with('.')
        || image.starts_with('/')
        || image.to_ascii_lowercase().contains("dockerfile")
        || image.ends_with('/')
}

/// Whether `image` is an image reference the runner can pull: `[registry/]name[:tag][@digest]`.
fn reference(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= 255
        && image
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_/:@".contains(&b))
        && !image.starts_with(['-', ':', '@'])
}

/// The `containers` of every level (the top's first, then each environment's that adds a class);
/// `classes` are the Durable Object classes the Worker defines. Returns `OPNGW_CONTAINERS`.
#[allow(clippy::too_many_lines)] // one check after the other
pub(crate) fn containers(
    config: &Map<String, Value>,
    classes: &BTreeSet<String>,
    out: &mut Out,
) -> Option<String> {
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
    let mut found = Map::new();
    for (at, level) in levels {
        for (i, c) in level
            .get("containers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let path = format!("{at}containers[{i}]");
            let text = |key: &str| c.get(key).and_then(Value::as_str).map(str::to_owned);
            let Some(class) = text("class_name").filter(|n| classes.contains(n)) else {
                out.error(
                    format!("{path}.class_name"),
                    "invalid_config",
                    "class_name names a Durable Object class this Worker binds (durable_objects.bindings without script_name)",
                );
                continue;
            };
            if found.contains_key(&class) {
                continue;
            }
            let image = text("image").unwrap_or_default();
            if build_path(&image)
                || c.get("image_build_context").is_some()
                || c.get("image_vars").is_some()
            {
                out.error(
                    format!("{path}.image"),
                    "unsupported_binding",
                    super::roadmap_link("Container images built from a Dockerfile are planned: ROADMAP M23, v0.2.0 (#m23--bindings--runtime). Until then build and push the image yourself and give its reference (registry/name:tag)"),
                );
                continue;
            }
            if !reference(&image) {
                out.error(
                    format!("{path}.image"),
                    "invalid_config",
                    "image is an image reference: [registry/]name[:tag][@digest], lowercase",
                );
                continue;
            }
            let (instance_type, memory, cpu) = match c.get("instance_type") {
                None | Some(Value::Null) => ("lite".to_owned(), 256, 62),
                Some(Value::String(t)) => {
                    if let Some((name, memory, cpu)) =
                        INSTANCE_TYPES.iter().find(|(name, _, _)| name == t)
                    {
                        ((*name).to_owned(), *memory, *cpu)
                    } else {
                        out.error(
                            format!("{path}.instance_type"),
                            "invalid_config",
                            "instance_type is lite, basic, standard-1, standard-2, standard-3, standard-4 or { vcpu, memory_mib }",
                        );
                        continue;
                    }
                }
                Some(Value::Object(custom)) => {
                    let vcpu = custom.get("vcpu").and_then(Value::as_f64).unwrap_or(0.0625);
                    let memory = custom
                        .get("memory_mib")
                        .and_then(Value::as_u64)
                        .unwrap_or(256);
                    if !(0.0625..=4.0).contains(&vcpu) || !(128..=12288).contains(&memory) {
                        out.error(
                            format!("{path}.instance_type"),
                            "invalid_config",
                            "a custom instance type has vcpu 0.0625 to 4 and memory_mib 128 to 12288",
                        );
                        continue;
                    }
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let cpu = (vcpu * 1000.0).round() as u64;
                    ("custom".to_owned(), memory, cpu)
                }
                Some(_) => {
                    out.error(
                        format!("{path}.instance_type"),
                        "invalid_config",
                        "instance_type is a name or { vcpu, memory_mib }",
                    );
                    continue;
                }
            };
            let instances = match c.get("max_instances") {
                None | Some(Value::Null) => DEFAULT_INSTANCES,
                Some(v) => {
                    if let Some(n) = v.as_u64().filter(|n| (1..=MAX_INSTANCES).contains(n)) {
                        n
                    } else {
                        out.error(
                            format!("{path}.max_instances"),
                            "invalid_config",
                            format!("max_instances is 1 to {MAX_INSTANCES} on opngw"),
                        );
                        continue;
                    }
                }
            };
            if found.len() == MAX_CLASSES {
                out.error(
                    path,
                    "too_many",
                    format!("at most {MAX_CLASSES} container classes"),
                );
                break;
            }
            found.insert(
                class,
                serde_json::json!({
                    "image": image,
                    "instance_type": instance_type,
                    "memory_mib": memory,
                    "cpu_millis": cpu,
                    "max_instances": instances,
                }),
            );
        }
    }
    (!found.is_empty()).then(|| Value::Object(found).to_string())
}
