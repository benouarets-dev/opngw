//! Workers projects without `opngw.yaml` (ADR-0122): the dry-run translation of a Wrangler
//! configuration, and the manifest of a repository directory that has only a Wrangler file.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::tenant_scope;
use super::environments::join_path;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;

/// Most files a translation request carries, and their size together.
const MAX_FILES: usize = 16;
const MAX_BYTES: usize = 1 << 20;

/// What to translate: the files themselves, or a GitHub repository directory.
#[derive(Deserialize, ToSchema)]
pub struct TranslateInput {
    /// File contents by path relative to the project directory; read are `wrangler.json`,
    /// `wrangler.jsonc`, `wrangler.toml`, `package.json`, `.dev.vars.example` and
    /// `cloudflare.config.ts`.
    #[serde(default)]
    pub files: Option<BTreeMap<String, String>>,
    /// `https://github.com/<owner>/<repo>` (instead of `files`).
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub installation_id: Option<i64>,
    /// Token for a private repository; not stored.
    #[serde(default)]
    pub token: Option<String>,
    /// The route's host when the configuration has no routes (the stand-in for `workers.dev`).
    #[serde(default)]
    pub host: Option<String>,
    /// The output of the project's build with the generated Dockerfile (at most 1 MiB, its end
    /// is enough): a cf CLI project (`cloudflare.config.ts`) is then translated from the
    /// configuration the build wrote (ADR-0122 addendum 2026-12-05), as deployments do.
    #[serde(default)]
    pub build_output: Option<String>,
}

impl std::fmt::Debug for TranslateInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TranslateInput")
            .field("repository", &self.repository)
            .field("branch", &self.branch)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn default_branch() -> String {
    "main".into()
}

/// The framework a project builds with.
#[derive(Debug, Serialize, ToSchema)]
pub struct FrameworkView {
    pub id: String,
    pub name: String,
    pub adapter: Option<String>,
}

/// A finding of the translation (ADR-0122 §8).
#[derive(Debug, Serialize, ToSchema)]
pub struct DiagnosticView {
    /// `error`, `warning` or `info`.
    pub level: String,
    /// Key path in Wrangler's notation; empty for the whole file.
    pub path: String,
    pub code: String,
    pub message: String,
    pub docs: String,
}

/// One line of the import preview (ADR-0122 addendum 2026-12-07): a Wrangler key path and the
/// `opngw.yaml` path it became, or why it was not imported.
#[derive(Debug, Serialize, ToSchema)]
pub struct MappingView {
    /// Key path in Wrangler's notation (`d1_databases[0]`, `vars.API_URL`, `env.staging`).
    pub wrangler: String,
    /// The `opngw.yaml` path (`resources.db`, `components.worker.env.API_URL`); null when not
    /// imported.
    pub opngw: Option<String>,
    /// The diagnostic code on this path (why it was not imported, or a note on how).
    pub code: Option<String>,
    /// How it was imported, in a few words.
    pub note: Option<String>,
    /// The application a service binding or tail consumer reaches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
}

/// The translation (ADR-0122 §2).
#[derive(Debug, Serialize, ToSchema)]
pub struct TranslationView {
    /// The Wrangler file read; null without one.
    pub source: Option<String>,
    pub framework: Option<FrameworkView>,
    /// False when any diagnostic is an error.
    pub ok: bool,
    /// The `opngw.yaml` text; null with errors.
    pub manifest: Option<String>,
    /// Dockerfile per built component; null with errors.
    pub dockerfiles: Option<BTreeMap<String, String>>,
    pub diagnostics: Vec<DiagnosticView>,
    /// The field-by-field preview, ordered by Wrangler key path.
    pub mapping: Vec<MappingView>,
    /// A cf CLI project without `build_output`: the manifest is provisional; deployments
    /// translate the configuration its build writes.
    pub deferred: bool,
}

impl From<opngw_wrangler::Translation> for TranslationView {
    fn from(t: opngw_wrangler::Translation) -> Self {
        Self {
            source: t.source,
            framework: t.framework.as_ref().map(framework_view),
            ok: t.ok,
            manifest: t.manifest,
            dockerfiles: t.dockerfiles,
            diagnostics: t.diagnostics.into_iter().map(diagnostic_view).collect(),
            mapping: t
                .mapping
                .into_iter()
                .map(|m| MappingView {
                    wrangler: m.wrangler,
                    opngw: m.opngw,
                    code: m.code.map(str::to_owned),
                    note: m.note,
                    application: m.application,
                })
                .collect(),
            deferred: t.deferred,
        }
    }
}

pub(super) fn framework_view(f: &opngw_wrangler::Framework) -> FrameworkView {
    FrameworkView {
        id: f.id.to_owned(),
        name: f.name.to_owned(),
        adapter: f.adapter.map(str::to_owned),
    }
}

pub(super) fn diagnostic_view(d: opngw_wrangler::Diagnostic) -> DiagnosticView {
    DiagnosticView {
        level: match d.level {
            opngw_wrangler::Level::Error => "error",
            opngw_wrangler::Level::Warning => "warning",
            opngw_wrangler::Level::Info => "info",
        }
        .to_owned(),
        path: d.path,
        code: d.code.to_owned(),
        message: d.message,
        docs: d.docs,
    }
}

/// Translates a Workers project's Wrangler configuration into an `opngw.yaml` without storing
/// anything (ADR-0122 §2): the answer is 200 also when the translation has errors.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/translate",
    tag = "applications", request_body = TranslateInput, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = TranslationView)))]
pub async fn translate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<TranslateInput>,
) -> ApiResult<Json<TranslationView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let host = input
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(host) = &host
        && !valid_host(host)
    {
        return Err(ApiError::bad_request(
            "host: a host name such as web.example.com",
        ));
    }
    let files = match (input.files, input.repository) {
        (Some(files), None) => {
            if files.len() > MAX_FILES || files.values().map(String::len).sum::<usize>() > MAX_BYTES
            {
                return Err(ApiError::bad_request(format!(
                    "files: at most {MAX_FILES} files and 1 MiB together"
                )));
            }
            files
                .into_iter()
                .filter(|(k, _)| opngw_wrangler::READ_FILES.contains(&k.trim_start_matches("./")))
                .map(|(k, v)| (k.trim_start_matches("./").to_owned(), v))
                .collect()
        }
        (None, Some(repository)) => {
            if let Some(id) = input.installation_id
                && !state
                    .github
                    .tenant_github_installations(tenant, None)
                    .await?
                    .iter()
                    .any(|i| i.installation_id == id)
            {
                return Err(ApiError::forbidden());
            }
            let repository = crate::github::Repository::parse(&repository).ok_or_else(|| {
                ApiError::bad_request("repository: a https://github.com/<owner>/<repo> URL")
            })?;
            let token = match input.installation_id {
                Some(id) => Some(
                    super::github::installation_token(&state, id)
                        .await
                        .map_err(|e| {
                            ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e)
                        })?,
                ),
                None => input.token.filter(|t| !t.is_empty()),
            };
            let api = state
                .hosting_config
                .as_ref()
                .map_or("https://api.github.com", |h| h.github_api.as_str());
            let github = crate::github::GitHub::new(api);
            let dir = input.path.trim_matches('/').to_owned();
            read_project(|file| {
                let (github, repository, branch, token, file) = (
                    &github,
                    &repository,
                    &input.branch,
                    token.as_deref(),
                    join_path(&dir, &file),
                );
                async move {
                    github
                        .file(repository, branch, &file, token)
                        .await
                        .map_err(|e| {
                            ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e)
                        })
                }
            })
            .await?
        }
        _ => {
            return Err(ApiError::bad_request("give either files or repository"));
        }
    };
    let input_files = opngw_wrangler::Input { files, host };
    let translation = opngw_wrangler::translate(&input_files);
    let translation = with_build_output(translation, &input_files, input.build_output)?;
    let translation = with_installation(&state, translation).await?;
    Ok(Json(translation.into()))
}

/// The translation with what this installation cannot serve, on the Wrangler key each resource
/// came from (ADR-0166 §4).
async fn with_installation(
    state: &AppState,
    mut translation: opngw_wrangler::Translation,
) -> ApiResult<opngw_wrangler::Translation> {
    let Some(manifest) = translation
        .manifest
        .as_deref()
        .and_then(|m| opngw_core::manifest::parse(m).ok())
    else {
        return Ok(translation);
    };
    let capabilities = crate::runtime_compat::capabilities(state).await?;
    let mapping = translation.mapping.clone();
    let path_of = |resource: &str| {
        let target = format!("resources.{resource}");
        mapping
            .iter()
            .find(|m| {
                m.opngw
                    .as_deref()
                    .is_some_and(|o| o == target || o.starts_with(&format!("{target}.")))
            })
            .map_or(target.clone(), |m| m.wrangler.clone())
    };
    let found = crate::runtime_compat::check(&manifest, &capabilities, &path_of);
    if !found.is_empty() {
        translation.ok = false;
        translation.diagnostics.extend(found);
    }
    Ok(translation)
}

/// A cf CLI project's translation once its build ran (ADR-0122 addendum 2026-12-05): the
/// configuration the build printed, translated; every other translation as it is.
fn with_build_output(
    translation: opngw_wrangler::Translation,
    input_files: &opngw_wrangler::Input,
    output: Option<String>,
) -> ApiResult<opngw_wrangler::Translation> {
    match output {
        Some(output) if translation.deferred && translation.ok => {
            if output.len() > MAX_BYTES {
                return Err(ApiError::bad_request("build_output: at most 1 MiB"));
            }
            let name = translation
                .manifest
                .as_deref()
                .and_then(|m| opngw_core::manifest::parse(m).ok())
                .map(|m| m.name);
            let built = opngw_wrangler::built_config(&output).map_err(|e| {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "wrangler_unsupported", e)
            })?;
            Ok(opngw_wrangler::translate_built(
                input_files,
                &built,
                name.as_deref(),
            ))
        }
        _ => Ok(translation),
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// The files the translator reads, from a project directory (`read(<relative path>)`).
pub(super) async fn read_project<F, Fut>(read: F) -> ApiResult<BTreeMap<String, String>>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = ApiResult<Option<String>>>,
{
    let mut files = BTreeMap::new();
    for file in opngw_wrangler::READ_FILES {
        if let Some(text) = read(file.to_owned()).await? {
            files.insert(file.to_owned(), text);
        }
    }
    Ok(files)
}

/// The manifest of a project directory without `opngw.yaml` (ADR-0122 §1): its Wrangler file
/// translated. `None` when there is no Wrangler file either. `previous` is the application's
/// stored manifest: a translation without routes keeps the routes the previous one had (the host
/// given at import). A translation with errors refuses with `422 wrangler_unsupported`.
pub(super) async fn project_manifest<F, Fut>(
    read: F,
    host: Option<&str>,
    previous: Option<&str>,
) -> ApiResult<Option<(String, opngw_core::manifest::Manifest)>>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = ApiResult<Option<String>>>,
{
    let files = read_project(read).await?;
    // A cf CLI project (cloudflare.config.ts only) is refused with its diagnostic.
    if opngw_wrangler::config_file(|f| files.contains_key(f)).is_none()
        && !files.contains_key("cloudflare.config.ts")
    {
        return Ok(None);
    }
    let previous_host = previous
        .and_then(|text| opngw_core::manifest::parse(text).ok())
        .and_then(|m| {
            m.components
                .into_iter()
                .find(|c| c.name == opngw_wrangler::COMPONENT)
                .and_then(|c| c.routes.into_iter().next())
                .map(|r| r.host)
        });
    let host = host
        .map(str::to_owned)
        .or(previous_host)
        .filter(|h| valid_host(h));
    let translation = opngw_wrangler::translate(&opngw_wrangler::Input { files, host });
    match translation.manifest.as_deref() {
        Some(text) if translation.ok => {
            let manifest = opngw_core::manifest::parse(text).map_err(|problems| {
                let lines: Vec<String> = problems.iter().map(ToString::to_string).collect();
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_manifest",
                    lines.join("\n"),
                )
            })?;
            Ok(Some((text.to_owned(), manifest)))
        }
        _ => {
            let message = format!(
                "{} cannot run on opngw as it is:\n{}",
                translation
                    .source
                    .as_deref()
                    .unwrap_or("the Wrangler configuration"),
                translation.errors()
            );
            let diagnostics: Vec<DiagnosticView> = translation
                .diagnostics
                .into_iter()
                .map(diagnostic_view)
                .collect();
            Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "wrangler_unsupported",
                message,
            )
            .with_diagnostics(serde_json::to_value(diagnostics).unwrap_or_default()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::valid_host;

    #[test]
    fn hosts() {
        assert!(valid_host("web.example.com"));
        assert!(!valid_host("localhost"));
        assert!(!valid_host("-a.example.com"));
        assert!(!valid_host("a b.example.com"));
    }
}
