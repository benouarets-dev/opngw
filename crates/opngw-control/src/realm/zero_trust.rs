//! The Zero Trust client of a user directory (ADR-0112): gateways sign people in to Zero Trust
//! routes with the authorization code flow and PKCE as this public client. Its id follows from the
//! realm's, it is created on first use, and it may send codes only to the callback of hosts whose
//! Zero Trust routes name the realm in the published configuration.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use opngw_core::config::RouteConfig;
use ring::digest::{SHA256, digest};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use super::brand::Branding;
use super::org::OrganizationMode;
use super::{Client, ClientKind};

/// Where gateways receive codes, on the host of the protected application.
pub const CALLBACK_PATH: &str = "/.well-known/opngw/zt/callback";
/// How long a revocation is distributed: the longest Zero Trust session (24 hours) and some clock
/// skew. Older sessions and tokens have expired anyway.
pub const REVOCATION_SECONDS: i64 = 86_400 + 300;
/// Scopes gateways ask for.
pub const SCOPE: &str = "openid email profile groups";

/// `client_id` of a realm's Zero Trust client (stable, derived from the realm id).
#[must_use]
pub fn client_id(realm: Uuid) -> Uuid {
    let mut input = b"opngw:zero_trust:".to_vec();
    input.extend_from_slice(realm.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest(&SHA256, &input).as_ref()[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// Whether `id` is the Zero Trust client of `realm`.
#[must_use]
pub fn is_client(realm: Uuid, id: Uuid) -> bool {
    client_id(realm) == id
}

/// The client as it is stored: public, `groups` allowed, no registered addresses.
#[must_use]
pub fn client(realm: Uuid, now: OffsetDateTime) -> Client {
    Client {
        id: client_id(realm),
        realm_id: realm,
        name: "Zero Trust access".into(),
        kind: ClientKind::Spa,
        has_secret: false,
        redirect_uris: Vec::new(),
        logout_uris: Vec::new(),
        scopes: vec!["groups".into()],
        home_url: None,
        organizations: OrganizationMode::None,
        branding: Branding::default(),
        created_at: now,
        updated_at: now,
    }
}

/// Hosts with Zero Trust routes per realm id, of one published version.
type Hosts = HashMap<String, Vec<String>>;

/// Hosts of the newest published version, decoded once per version.
static CACHE: Mutex<Option<(u64, Arc<Hosts>)>> = Mutex::new(None);

/// Hosts (exact or `*.suffix`) of the Zero Trust routes that sign in through a directory: routes
/// with their own `login_url` or without a host take no codes.
fn hosts_of(routes: &[RouteConfig]) -> Hosts {
    let mut hosts = Hosts::new();
    for route in routes {
        let (Some(zt), Some(host)) = (&route.access.zero_trust, &route.host) else {
            continue;
        };
        if zt.login_url.is_none() {
            hosts
                .entry(zt.directory.clone())
                .or_default()
                .push(host.to_ascii_lowercase());
        }
    }
    hosts
}

/// Only the routes of a snapshot are read.
#[derive(serde::Deserialize)]
struct Routes {
    #[serde(default)]
    routes: Vec<RouteConfig>,
}

fn published_hosts(hub: &crate::sync::SyncHub) -> Arc<Hosts> {
    let Some(current) = hub.current() else {
        return Arc::default();
    };
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((version, hosts)) = cache.as_ref()
        && *version == current.version
    {
        return Arc::clone(hosts);
    }
    let hosts = Arc::new(
        serde_json::from_slice::<Routes>(&current.bytes)
            .map_or_else(|_| Hosts::new(), |r| hosts_of(&r.routes)),
    );
    *cache = Some((current.version, Arc::clone(&hosts)));
    hosts
}

/// Whether the callback `uri` belongs to one of `hosts`: https, the default port, exactly the
/// callback path without query or fragment.
fn allowed(hosts: &[String], uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.scheme() != "https"
        || url.port().is_some()
        || url.path() != CALLBACK_PATH
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    hosts.iter().any(|h| match h.strip_prefix('*') {
        Some(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        None => h == host,
    })
}

/// Whether the Zero Trust client of `realm` may send a code to `uri` now.
#[must_use]
pub fn allows_redirect(hub: &crate::sync::SyncHub, realm: Uuid, uri: &str) -> bool {
    published_hosts(hub)
        .get(&realm.to_string())
        .is_some_and(|hosts| allowed(hosts, uri))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: Option<&str>, directory: &str, login_url: Option<&str>) -> RouteConfig {
        serde_json::from_value(serde_json::json!({
            "host": host,
            "prefix": "/",
            "pool": "p",
            "access": { "zero_trust": { "directory": directory, "login_url": login_url } },
        }))
        .unwrap()
    }

    #[test]
    fn the_client_is_stable_per_realm() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(client_id(a), client_id(a));
        assert_ne!(client_id(a), client_id(b));
        assert!(is_client(a, client(a, crate::clock::now()).id));
        assert!(!client(a, crate::clock::now()).kind.confidential());
    }

    #[test]
    fn codes_go_only_to_the_callback_of_zero_trust_hosts() {
        let hosts = hosts_of(&[
            route(Some("grafana.example.com"), "r1", None),
            route(Some("*.int.example.com"), "r1", None),
            route(Some("portal.example.com"), "r1", Some("/login")),
            route(None, "r1", None),
            route(Some("other.example.com"), "r2", None),
        ]);
        let r1 = &hosts["r1"];
        let cb = |host: &str| format!("https://{host}{CALLBACK_PATH}");
        assert!(allowed(r1, &cb("grafana.example.com")));
        assert!(allowed(r1, &cb("ci.int.example.com")));
        for refused in [
            cb("int.example.com"),
            cb("portal.example.com"),
            cb("other.example.com"),
            cb("evil.example"),
            cb("grafana.example.com:8443"),
            format!("http://grafana.example.com{CALLBACK_PATH}"),
            format!("https://grafana.example.com{CALLBACK_PATH}?x=1"),
            "https://grafana.example.com/other".to_owned(),
            format!("https://a@grafana.example.com{CALLBACK_PATH}"),
        ] {
            assert!(!allowed(r1, &refused), "{refused}");
        }
    }
}
