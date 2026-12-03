//! Image registries of the organizations (ADR-0077): the control plane answers the docker CLI on
//! its own listener, issues short-lived access tokens (distribution token spec with its `OAuth2`
//! extension and device authorization) and forwards every request to the internal registry, with
//! names moved from `<org-slug>/<path>` to `orgs/<org-id>/<path>`.
//!
//! Builds and runners keep talking to the internal registry directly.

mod auth;
mod proxy;
mod upstream;

use std::sync::Arc;

use axum::Router;
use axum::routing::{any, get, post};
use uuid::Uuid;

pub use crate::cli_login::{Device, DeviceStatus};
pub use auth::Access;
pub(crate) use auth::{DEVICE_GRANT, no_store, oauth_error, param, params, start_device};
pub use upstream::{Manifest, UpstreamError};

use crate::api::AppStateRef;
use crate::config::RegistryConfig;

/// Prefix of the internal names of organization images.
const INTERNAL_PREFIX: &str = "orgs/";
/// Longest repository name (distribution limit).
const MAX_NAME: usize = 255;

/// The registry proxy: configuration, the client of the internal registry and the key of the
/// access tokens (pending device logins are shared with the API: [`crate::apps::Apps::devices`]).
pub struct Registry {
    /// Host the docker CLI uses, e.g. `registry.example.com`.
    pub public_host: String,
    /// `https://<public_host>` (`http://` for local development).
    pub public_url: String,
    /// Lifetime of access tokens.
    token_lifetime: time::Duration,
    upstream: upstream::Upstream,
    tokens: auth::Tokens,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("public_host", &self.public_host)
            .finish_non_exhaustive()
    }
}

impl Registry {
    /// Prepares the proxy from its configuration.
    ///
    /// # Errors
    ///
    /// Fails if the password or the CA file of the internal registry cannot be read.
    pub fn new(config: &RegistryConfig) -> Result<Arc<Self>, String> {
        let scheme = if config.local() { "http" } else { "https" };
        Ok(Arc::new(Self {
            public_url: format!("{scheme}://{}", config.public_host),
            public_host: config.public_host.clone(),
            token_lifetime: time::Duration::seconds(config.token_seconds),
            upstream: upstream::Upstream::new(config)?,
            tokens: auth::Tokens::generate()?,
        }))
    }
}

/// The router of the registry listener: token, device and revocation endpoints and `/v2/`.
pub fn router(state: AppStateRef) -> Router {
    Router::new()
        .route("/token", get(auth::token_get).post(auth::token_post))
        .route("/device", post(auth::device))
        .route("/revoke", post(auth::revoke))
        .route("/v2", any(proxy::base))
        .route("/v2/", any(proxy::base))
        .route("/v2/{*rest}", any(proxy::proxy))
        .with_state(state)
}

/// A public repository name split into the organization's slug and the path below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicName<'a> {
    /// Slug of the organization (first component).
    pub slug: &'a str,
    /// The rest, e.g. `shop/api`.
    pub path: &'a str,
}

/// Splits `<org-slug>/<path>`; `None` unless both parts are valid repository name components.
#[must_use]
pub fn split_public(name: &str) -> Option<PublicName<'_>> {
    let (slug, path) = name.split_once('/')?;
    (crate::domain::is_valid_slug(slug) && valid_path(path) && name.len() <= MAX_NAME)
        .then_some(PublicName { slug, path })
}

/// The internal name of an organization's repository: `orgs/<org-id>/<path>`.
#[must_use]
pub fn internal_name(org: Uuid, path: &str) -> String {
    format!("{INTERNAL_PREFIX}{org}/{path}")
}

/// The path of an internal name of `org`, if it belongs to it.
#[must_use]
pub fn internal_path(org: Uuid, internal: &str) -> Option<&str> {
    internal
        .strip_prefix(INTERNAL_PREFIX)
        .and_then(|rest| rest.strip_prefix(org.to_string().as_str()))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|path| valid_path(path))
}

/// A repository path: components of lowercase letters and digits, joined by `.`, `_`, `__` or
/// dashes, separated by `/` (the distribution grammar).
#[must_use]
pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_NAME
        && path.split('/').all(|component| {
            let bytes = component.as_bytes();
            let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            !bytes.is_empty()
                && bytes.first().is_some_and(alnum)
                && bytes.last().is_some_and(alnum)
                && bytes
                    .iter()
                    .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))
                && !component.contains("..")
                && !component.contains("___")
                && !component.contains("._")
                && !component.contains("_.")
                && !component.contains(".-")
                && !component.contains("-.")
                && !component.contains("_-")
                && !component.contains("-_")
        })
}

/// The image a runner pulls for `image` (ADR-0077): `<public_host>/<slug>/<path>…` of the tenant's
/// own organization becomes `<pull_registry>/orgs/<org-id>/<path>…`. Other images stay as they
/// are; `None` names an image of another organization.
#[must_use]
pub fn runner_image(
    image: &str,
    public_host: &str,
    pull_registry: &str,
    org: (Uuid, &str),
) -> Option<String> {
    let Some(rest) = image
        .strip_prefix(public_host)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return Some(image.to_owned());
    };
    let (slug, rest) = rest.split_once('/')?;
    (slug == org.1).then(|| format!("{pull_registry}/{}", internal_name(org.0, rest)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_and_internal_names_map_both_ways() {
        let org = Uuid::now_v7();
        let name = split_public("acme/shop/api").unwrap();
        assert_eq!(
            name,
            PublicName {
                slug: "acme",
                path: "shop/api"
            }
        );
        let internal = internal_name(org, name.path);
        assert_eq!(internal, format!("orgs/{org}/shop/api"));
        assert_eq!(internal_path(org, &internal), Some("shop/api"));
        assert_eq!(internal_path(Uuid::now_v7(), &internal), None);
        assert_eq!(internal_path(org, &format!("orgs/{org}x/shop")), None);
        assert_eq!(internal_path(org, "0123456789ab/shop/api"), None, "builds");
        for bad in [
            "acme",
            "acme/",
            "Acme/shop",
            "acme/Shop",
            "-acme/shop",
            "acme/shop/",
            "acme//shop",
            "acme/-shop",
            "acme/shop..x",
            "acme/sh op",
            "acme/../x",
        ] {
            assert_eq!(split_public(bad), None, "{bad}");
        }
        for good in ["acme/a", "acme/a.b_c-d/e__f", "acme/a--b", "a-1/x/y/z"] {
            assert!(split_public(good).is_some(), "{good}");
        }
        assert!(split_public(&format!("acme/{}", "a".repeat(260))).is_none());
    }

    #[test]
    fn runner_images_of_the_own_organization_come_from_the_pull_registry() {
        let org = Uuid::now_v7();
        let pinned = "@sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            runner_image(
                &format!("registry.example.com/acme/shop/api{pinned}"),
                "registry.example.com",
                "localhost:5000",
                (org, "acme")
            ),
            Some(format!("localhost:5000/orgs/{org}/shop/api{pinned}"))
        );
        assert_eq!(
            runner_image(
                &format!("registry.example.com/other/api{pinned}"),
                "registry.example.com",
                "localhost:5000",
                (org, "acme")
            ),
            None
        );
        let foreign = format!("ghcr.io/acme/api{pinned}");
        assert_eq!(
            runner_image(
                &foreign,
                "registry.example.com",
                "localhost:5000",
                (org, "acme")
            ),
            Some(foreign.clone())
        );
        let lookalike = format!("registry.example.com.evil/acme/api{pinned}");
        assert_eq!(
            runner_image(
                &lookalike,
                "registry.example.com",
                "localhost:5000",
                (org, "acme")
            ),
            Some(lookalike.clone())
        );
    }
}
