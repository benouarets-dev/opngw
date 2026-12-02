//! `/v2/`: checks the access token of every request, moves repository names between
//! `<org-slug>/<path>` and `orgs/<org-id>/<path>` and streams the request and the answer between
//! the docker CLI and the internal registry.

use std::fmt::Write as _;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Limited};
use uuid::Uuid;

use super::auth::Claims;
use super::{Registry, internal_name, split_public};
use crate::api::AppStateRef;
use crate::audit::AuditEntry;

/// Largest tag list or error answer that is rewritten (other bodies stream untouched).
const MAX_REWRITTEN: usize = 8 * 1024 * 1024;
/// Headers that belong to one connection and are never forwarded.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// What a `/v2/<name>/…` request addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// `manifests/<reference>`.
    Manifest(String),
    /// `blobs/<digest>`.
    Blob,
    /// `blobs/uploads/[<id>]`.
    Upload,
    /// `tags/list`.
    Tags,
}

/// A request below `/v2/`: the repository name, the rest of the path and what it addresses.
#[derive(Debug, PartialEq, Eq)]
struct Target<'a> {
    name: &'a str,
    suffix: &'a str,
    kind: Kind,
}

/// Splits the path after `/v2/` (the distribution API's routes).
fn parse(rest: &str) -> Option<Target<'_>> {
    let target = |end: usize, kind| Target {
        name: &rest[..end],
        suffix: &rest[end..],
        kind,
    };
    if let Some(name) = rest.strip_suffix("/tags/list") {
        return Some(target(name.len(), Kind::Tags));
    }
    if let Some(i) = rest.rfind("/blobs/uploads") {
        let tail = &rest[i + "/blobs/uploads".len()..];
        let id = tail.strip_prefix('/').unwrap_or(tail);
        return (tail.is_empty() || (tail.starts_with('/') && !id.contains('/')))
            .then(|| target(i, Kind::Upload));
    }
    if let Some(i) = rest.rfind("/manifests/") {
        let reference = &rest[i + "/manifests/".len()..];
        return (!reference.is_empty() && !reference.contains('/'))
            .then(|| target(i, Kind::Manifest(reference.to_owned())));
    }
    if let Some(i) = rest.rfind("/blobs/") {
        let digest = &rest[i + "/blobs/".len()..];
        return (!digest.is_empty() && !digest.contains('/')).then(|| target(i, Kind::Blob));
    }
    None
}

/// The action a request needs, and the actions the challenge asks for.
fn action(method: &Method, kind: &Kind) -> Option<(&'static str, &'static str)> {
    let read = matches!(*method, Method::GET | Method::HEAD);
    match kind {
        Kind::Tags | Kind::Manifest(_) | Kind::Blob if read => Some(("pull", "pull")),
        Kind::Manifest(_) if *method == Method::PUT => Some(("push", "pull,push")),
        Kind::Manifest(_) | Kind::Blob if *method == Method::DELETE => Some(("delete", "delete")),
        Kind::Upload => Some(("push", "pull,push")),
        _ => None,
    }
}

/// An error in the registry's format.
fn error(status: StatusCode, code: &str, message: &str) -> Response {
    let mut response = (
        status,
        axum::Json(serde_json::json!({ "errors": [{ "code": code, "message": message }] })),
    )
        .into_response();
    api_version(response.headers_mut());
    response
}

fn api_version(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
}

/// 401 with the challenge that sends the docker CLI to the token endpoint.
fn challenge(registry: &Registry, scope: Option<String>, insufficient: bool) -> Response {
    let mut value = format!(
        "Bearer realm=\"{}/token\",service=\"{}\"",
        registry.public_url, registry.public_host
    );
    if let Some(scope) = scope {
        let _ = write!(value, ",scope=\"{scope}\"");
    }
    if insufficient {
        value.push_str(",error=\"insufficient_scope\"");
    }
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        if insufficient {
            "DENIED"
        } else {
            "UNAUTHORIZED"
        },
        if insufficient {
            "requested access to the resource is denied"
        } else {
            "authentication required"
        },
    );
    if let Ok(value) = HeaderValue::from_str(&value) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn claims(registry: &Registry, headers: &HeaderMap) -> Option<Claims> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    registry.verify(token.trim())
}

fn registry(state: &AppStateRef) -> Result<&Registry, crate::api::ApiError> {
    state
        .registry
        .as_deref()
        .ok_or_else(crate::api::ApiError::not_found)
}

/// `/v2/`: 200 with a valid access token, else the challenge (the docker CLI's first request).
pub(super) async fn base(State(state): State<AppStateRef>, headers: HeaderMap) -> Response {
    let registry = match registry(&state) {
        Ok(registry) => registry,
        Err(e) => return e.into_response(),
    };
    if claims(registry, &headers).is_none() {
        return challenge(registry, None, false);
    }
    let mut response = axum::Json(serde_json::json!({})).into_response();
    api_version(response.headers_mut());
    response
}

/// Rewrites the query of a cross-repository mount: `from` becomes the internal name if the token
/// may pull it, else the mount parameters are dropped and the registry starts a normal upload.
fn mount_query(query: &str, claims: &Claims) -> String {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let from = pairs
        .iter()
        .find(|(k, _)| k == "from")
        .and_then(|(_, from)| {
            let org = claims.allows(from, "pull")?;
            Some(internal_name(org, split_public(from)?.path))
        });
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in &pairs {
        match (key.as_str(), &from) {
            ("from", Some(internal)) => {
                serializer.append_pair(key, internal);
            }
            ("from" | "mount", None) => {}
            _ => {
                serializer.append_pair(key, value);
            }
        }
    }
    serializer.finish()
}

/// A `Location` (or `Link` target) of the internal registry as the public registry's URL.
fn public_location(value: &str, internal: &str, public: &str, public_url: &str) -> String {
    let path = match value.find("://") {
        Some(i) => {
            let after = &value[i + 3..];
            after.find('/').map_or("/", |j| &after[j..])
        }
        None => value,
    };
    let path = match path
        .strip_prefix("/v2/")
        .and_then(|rest| rest.strip_prefix(internal))
    {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '?']) => {
            format!("/v2/{public}{rest}")
        }
        _ => path.to_owned(),
    };
    format!("{public_url}{path}")
}

/// Forwards a request of the docker CLI to the internal registry.
pub(super) async fn proxy(State(state): State<AppStateRef>, request: Request) -> Response {
    let registry = match registry(&state) {
        Ok(registry) => registry,
        Err(e) => return e.into_response(),
    };
    let (parts, body) = request.into_parts();
    let claims = claims(registry, &parts.headers);
    let rest = parts.uri.path().strip_prefix("/v2/").unwrap_or_default();
    if rest == "_catalog" {
        // The catalog would show other organizations' repositories; the console lists the own.
        return match claims {
            Some(_) => error(
                StatusCode::NOT_FOUND,
                "UNSUPPORTED",
                "the catalog is not available; list repositories in the console",
            ),
            None => challenge(registry, None, false),
        };
    }
    let Some(target) = parse(rest) else {
        return error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown path");
    };
    let Some(public) = split_public(target.name) else {
        return error(
            StatusCode::NOT_FOUND,
            "NAME_INVALID",
            "repository names are <organization>/<path>",
        );
    };
    let Some((action, wanted)) = action(&parts.method, &target.kind) else {
        return error(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "the operation is unsupported",
        );
    };
    let scope = format!("repository:{}:{wanted}", target.name);
    let Some(claims) = claims else {
        return challenge(registry, Some(scope), false);
    };
    let Some(org) = claims.allows(target.name, action) else {
        return challenge(registry, Some(scope), true);
    };
    let internal = internal_name(org, public.path);
    let mut upstream_path = format!("/v2/{internal}{}", target.suffix);
    if let Some(query) = parts.uri.query() {
        let query = if target.kind == Kind::Upload && parts.method == Method::POST {
            mount_query(query, &claims)
        } else {
            query.to_owned()
        };
        if !query.is_empty() {
            upstream_path.push('?');
            upstream_path.push_str(&query);
        }
    }
    let mut headers = parts.headers.clone();
    for name in HOP_BY_HOP
        .iter()
        .copied()
        .chain(["host", "authorization", "transfer-encoding"])
    {
        headers.remove(name);
    }
    let response = match registry
        .upstream
        .send(parts.method.clone(), &upstream_path, headers, body)
        .await
    {
        Ok(response) => response,
        Err(e) => {
            tracing::warn!(error = %e, "internal registry unreachable");
            return error(
                StatusCode::BAD_GATEWAY,
                "UNAVAILABLE",
                "the registry is not available",
            );
        }
    };
    record(&state, &claims, (&parts.method, &target, org), &response).await;
    let names = Names {
        internal: &internal,
        public: target.name,
        slug: public.slug,
        org,
        public_url: &registry.public_url,
    };
    answer(response, &names, &parts.method, &target.kind).await
}

/// Both names of the addressed repository.
struct Names<'a> {
    internal: &'a str,
    public: &'a str,
    slug: &'a str,
    org: Uuid,
    public_url: &'a str,
}

/// Points `Location` and `Link` of the internal registry to the public registry.
fn rename_headers(headers: &mut HeaderMap, names: &Names<'_>) {
    for name in [header::LOCATION, header::LINK] {
        let Some(value) = headers.get(&name).and_then(|v| v.to_str().ok()) else {
            continue;
        };
        let public =
            |url: &str| public_location(url, names.internal, names.public, names.public_url);
        let rewritten = if name == header::LINK {
            // `<url>; rel="next"`
            match (value.find('<'), value.find('>')) {
                (Some(start), Some(end)) if start < end => format!(
                    "{}<{}>{}",
                    &value[..start],
                    public(&value[start + 1..end]),
                    &value[end + 1..]
                ),
                _ => continue,
            }
        } else {
            public(value)
        };
        if let Ok(value) = HeaderValue::from_str(&rewritten) {
            headers.insert(name, value);
        }
    }
}

/// The internal registry's answer for the docker CLI: headers renamed, bodies streamed, tag lists
/// and errors (small, they name the repository) read and renamed.
async fn answer(
    response: axum::http::Response<hyper::body::Incoming>,
    names: &Names<'_>,
    method: &Method,
    kind: &Kind,
) -> Response {
    let status = response.status();
    let (mut head, body) = response.into_parts();
    for name in HOP_BY_HOP
        .iter()
        .copied()
        .chain(["transfer-encoding", "www-authenticate"])
    {
        head.headers.remove(name);
    }
    rename_headers(&mut head.headers, names);
    api_version(&mut head.headers);
    let tags = *kind == Kind::Tags && status.is_success();
    let rewrite =
        *method != Method::HEAD && (tags || status.is_client_error() || status.is_server_error());
    if !rewrite {
        return Response::from_parts(head, Body::new(body));
    }
    let Ok(bytes) = Limited::new(body, MAX_REWRITTEN).collect().await else {
        return error(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            "the registry is not available",
        );
    };
    let bytes = bytes.to_bytes();
    let renamed = if tags {
        let mut list: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if let Some(object) = list.as_object_mut() {
            object.insert("name".into(), names.public.into());
        }
        serde_json::to_vec(&list).unwrap_or_default()
    } else {
        String::from_utf8_lossy(&bytes)
            .replace(names.internal, names.public)
            .replace(&format!("orgs/{}/", names.org), &format!("{}/", names.slug))
            .into_bytes()
    };
    head.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(head, Body::from(renamed))
}

/// Records pushed tags and deletions in the audit log of the organization.
async fn record(
    state: &AppStateRef,
    claims: &Claims,
    (method, target, org): (&Method, &Target<'_>, Uuid),
    response: &axum::http::Response<hyper::body::Incoming>,
) {
    let digest = response
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let entry = match (&target.kind, method) {
        (Kind::Manifest(reference), &Method::PUT)
            if response.status() == StatusCode::CREATED && !reference.contains(':') =>
        {
            AuditEntry::new(
                Some(claims.sub),
                "registry.push",
                format!("registry:{}:{reference}", target.name),
            )
            .after(serde_json::json!({ "digest": digest }))
        }
        (Kind::Manifest(reference), &Method::DELETE)
            if response.status() == StatusCode::ACCEPTED =>
        {
            AuditEntry::new(
                Some(claims.sub),
                "registry.delete",
                format!("registry:{}@{reference}", target.name),
            )
        }
        _ => return,
    };
    if let Err(e) = state
        .registry_store
        .record_registry_change(entry.org(org))
        .await
    {
        tracing::warn!(error = %e, "registry change not recorded");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_split_like_the_distribution_api() {
        let target = |name, suffix, kind| Some(Target { name, suffix, kind });
        assert_eq!(
            parse("acme/api/manifests/latest"),
            target(
                "acme/api",
                "/manifests/latest",
                Kind::Manifest("latest".into())
            )
        );
        assert_eq!(
            parse("acme/a/b/blobs/sha256:00"),
            target("acme/a/b", "/blobs/sha256:00", Kind::Blob)
        );
        assert_eq!(
            parse("acme/api/blobs/uploads/"),
            target("acme/api", "/blobs/uploads/", Kind::Upload)
        );
        assert_eq!(
            parse("acme/api/blobs/uploads/0b1c"),
            target("acme/api", "/blobs/uploads/0b1c", Kind::Upload)
        );
        assert_eq!(
            parse("acme/api/tags/list"),
            target("acme/api", "/tags/list", Kind::Tags)
        );
        for bad in [
            "acme/api",
            "acme/api/manifests/",
            "acme/api/manifests/a/b",
            "acme/api/blobs/uploads/a/b",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(action(&Method::GET, &Kind::Tags), Some(("pull", "pull")));
        assert_eq!(
            action(&Method::PUT, &Kind::Manifest("x".into())),
            Some(("push", "pull,push"))
        );
        assert_eq!(
            action(&Method::DELETE, &Kind::Blob),
            Some(("delete", "delete"))
        );
        assert_eq!(
            action(&Method::PATCH, &Kind::Upload),
            Some(("push", "pull,push"))
        );
        assert_eq!(action(&Method::PUT, &Kind::Tags), None);
    }

    #[test]
    fn locations_point_to_the_public_registry() {
        let org = Uuid::now_v7();
        let internal = internal_name(org, "api");
        let url = "https://registry.example.com";
        assert_eq!(
            public_location(
                &format!("https://registry:5000/v2/{internal}/blobs/uploads/u1?_state=x"),
                &internal,
                "acme/api",
                url
            ),
            "https://registry.example.com/v2/acme/api/blobs/uploads/u1?_state=x"
        );
        assert_eq!(
            public_location(
                &format!("/v2/{internal}/blobs/sha256:00"),
                &internal,
                "acme/api",
                url
            ),
            "https://registry.example.com/v2/acme/api/blobs/sha256:00"
        );
        // Another repository's name that only starts with the same characters stays.
        assert_eq!(
            public_location(&format!("/v2/{internal}x/tags"), &internal, "acme/api", url),
            format!("https://registry.example.com/v2/{internal}x/tags")
        );
    }

    #[test]
    fn mounts_from_repositories_out_of_reach_become_uploads() {
        let org = Uuid::now_v7();
        let claims = Claims {
            sub: Uuid::now_v7(),
            aud: "r".into(),
            exp: 0,
            access: vec![super::super::Access {
                name: "acme/base".into(),
                org,
                actions: vec!["pull".into()],
            }],
        };
        let query = mount_query("mount=sha256%3A00&from=acme%2Fbase", &claims);
        assert_eq!(query, format!("mount=sha256%3A00&from=orgs%2F{org}%2Fbase"));
        assert_eq!(
            mount_query("mount=sha256%3A00&from=other%2Fbase&x=1", &claims),
            "x=1"
        );
    }
}
