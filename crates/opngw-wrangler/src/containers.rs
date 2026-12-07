//! Containers (Wrangler's `containers`, ADR-0136 §2 and its addendum): each entry names a Durable
//! Object class of the Worker whose instances get a container of `image`. They become
//! `OPNGW_CONTAINERS`, `{"<class>": {"image", "instance_type", "memory_mib", "cpu_millis",
//! "max_instances"}}`: the runner gives the class `ctx.container` and starts the containers in
//! the environment's network.
//!
//! An `image` that is a Dockerfile or a build directory (ADR-0136 §2 addendum 2026-12-07) becomes
//! a component `container-<class>` of `kind: worker` with `replicas: 0`: the deployment builds it
//! from the repository like the Worker, and the class's `image` is `${OPNGW_IMAGE_<component>}`,
//! the built image.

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

/// A container image built from the repository: its component and build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContainerBuild {
    pub component: String,
    /// Directory relative to the project.
    pub context: String,
    /// Dockerfile relative to `context`.
    pub dockerfile: String,
    /// `image_vars` as build arguments.
    pub args: Map<String, Value>,
}

/// Longest class part of a build component's name (`OPNGW_IMAGE_container-<class>` stays a
/// placeholder name of at most 64 bytes).
const MAX_CLASS_LABEL: usize = 40;

/// `path` relative to the project without `.` segments; `None` outside the project.
fn project_path(path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains(['\\', '\0']) {
        return None;
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return None;
    }
    Some(if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    })
}

/// The build of `image` (a Dockerfile, or a directory with a `Dockerfile`) with the optional
/// `image_build_context` (the Dockerfile's directory by default), both relative to the
/// configuration: the context and the Dockerfile relative to it.
fn build_of(image: &str, context: Option<&str>) -> Result<(String, String), &'static str> {
    let path = project_path(image).ok_or("image is a path inside the project")?;
    let last = path.rsplit('/').next().unwrap_or_default();
    let file =
        if image.ends_with('/') || path == "." || !last.to_ascii_lowercase().contains("dockerfile")
        {
            if path == "." {
                "Dockerfile".to_owned()
            } else {
                format!("{path}/Dockerfile")
            }
        } else {
            path
        };
    let dir = file.rsplit_once('/').map_or(".", |(dir, _)| dir);
    let context = match context {
        Some(c) => {
            project_path(c).ok_or("image_build_context is a directory inside the project")?
        }
        None => dir.to_owned(),
    };
    let dockerfile = if context == "." {
        file.clone()
    } else if let Some(rest) = file.strip_prefix(&format!("{context}/")) {
        rest.to_owned()
    } else {
        return Err("on opngw the Dockerfile lies inside image_build_context");
    };
    Ok((context, dockerfile))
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
/// `classes` are the Durable Object classes the Worker defines, `taken` the names of the other
/// components. Returns `OPNGW_CONTAINERS` and the images to build.
#[allow(clippy::too_many_lines)] // one check after the other
pub(crate) fn containers(
    config: &Map<String, Value>,
    classes: &BTreeSet<String>,
    taken: &BTreeSet<String>,
    out: &mut Out,
) -> (Option<String>, Vec<ContainerBuild>) {
    let mut builds: Vec<ContainerBuild> = Vec::new();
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
            let build = if !image.is_empty()
                && (build_path(&image) || c.get("image_build_context").is_some())
            {
                let (context, dockerfile) =
                    match build_of(&image, text("image_build_context").as_deref()) {
                        Ok(b) => b,
                        Err(message) => {
                            out.error(format!("{path}.image"), "invalid_config", message);
                            continue;
                        }
                    };
                let mut args = Map::new();
                let mut bad = false;
                for (name, value) in c
                    .get("image_vars")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                {
                    let value = match value {
                        Value::String(v) => v.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => {
                            bad = true;
                            break;
                        }
                    };
                    args.insert(name.clone(), Value::String(value));
                }
                if bad || c.get("image_vars").is_some_and(|v| !v.is_object()) {
                    out.error(
                        format!("{path}.image_vars"),
                        "invalid_config",
                        "image_vars maps build argument names to strings",
                    );
                    continue;
                }
                let mut label = super::label(&class);
                label.truncate(MAX_CLASS_LABEL);
                let component = format!("container-{}", label.trim_end_matches('-'));
                if taken.contains(&component) || builds.iter().any(|b| b.component == component) {
                    out.error(
                        format!("{path}.class_name"),
                        "invalid_config",
                        format!("the image's build component {component} has the name of another component"),
                    );
                    continue;
                }
                Some(ContainerBuild {
                    component,
                    context,
                    dockerfile,
                    args,
                })
            } else {
                if c.get("image_vars").is_some() {
                    out.error(
                        format!("{path}.image_vars"),
                        "invalid_config",
                        "image_vars are build arguments: image is then a Dockerfile or a build directory (./…)",
                    );
                    continue;
                }
                None
            };
            let image = match &build {
                Some(b) => format!(
                    "${{{}{}}}",
                    opngw_core::manifest::IMAGE_VARIABLE_PREFIX,
                    b.component
                ),
                None => image,
            };
            if build.is_none() && !reference(&image) {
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
            builds.extend(build);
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
    (
        (!found.is_empty()).then(|| Value::Object(found).to_string()),
        builds,
    )
}
