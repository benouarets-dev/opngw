//! Authentication of requests (PLAN §5.4): default-deny, API keys, OAuth/OIDC access tokens, and the
//! signed identity header for targets (§5.5).

pub mod identity;
pub mod introspect;
pub mod jwks;
pub use opngw_identity::jwt;

use std::collections::HashMap;
use std::sync::Arc;

use http::HeaderMap;
use http::header::{AUTHORIZATION, HeaderName};
use opngw_core::auth::{ApiKeyConfig, DirectoryConfig, IdentityKey, RouteAccess};
use ring::digest::{SHA256, digest};

use self::introspect::{Introspector, PostClient, Secrets};
use self::jwks::JwksCache;

/// Clients and secrets for identity provider endpoints, shared by all configuration versions.
#[derive(Debug, Clone)]
pub struct IdpClients {
    /// JWKS fetching.
    pub jwks: jwks::HttpsClientHandle,
    /// Token introspection.
    pub post: PostClient,
    /// Code exchange at user directories (Zero Trust sign-in, ADR-0112).
    pub sign_in: PostClient,
    /// Introspection client secrets received from the control plane.
    pub secrets: Arc<Secrets>,
}

impl IdpClients {
    /// Clients trusting the public CA roots plus `extra` (e.g. an internal IdP's CA).
    #[must_use]
    pub fn new(extra: &[rustls_pki_types::CertificateDer<'static>]) -> Self {
        Self {
            jwks: if extra.is_empty() {
                jwks::https_client()
            } else {
                jwks::https_client_with(introspect::roots(extra))
            },
            post: introspect::client(introspect::roots(extra)),
            sign_in: introspect::sign_in_client(introspect::roots(extra)),
            secrets: Arc::default(),
        }
    }
}

/// Prefix of opngw API keys: `opngw_<live|test>_<id>_<secret>`.
pub const API_KEY_PREFIX: &str = "opngw_";
/// Alternative header for API keys.
pub static X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

/// How a caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// API key of the tenant.
    ApiKey,
    /// OAuth/OIDC access token.
    OAuth,
    /// Client certificate (mTLS) for API consumers (M11).
    Mtls,
    /// Identity-aware Zero Trust application session (M14).
    ZeroTrust,
}

impl Method {
    /// Name used in the identity header and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OAuth => "oauth",
            Self::Mtls => "mtls",
            Self::ZeroTrust => "zero_trust",
        }
    }
}

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Authentication method.
    pub method: Method,
    /// Subject: `key:<id>` for API keys, `sub` (or client id) for tokens.
    pub subject: String,
    /// Tenant of the route.
    pub tenant: Option<String>,
    /// API key id.
    pub key_id: Option<String>,
    /// OAuth client id.
    pub client_id: Option<String>,
    /// Issuer of the token.
    pub issuer: Option<String>,
    /// Organization of the directory the token is for.
    pub organization: Option<String>,
    /// Permissions of the person.
    pub permissions: Vec<String>,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Header that carried the credential (removed before forwarding; `None` for mTLS).
    pub credential_header: Option<HeaderName>,
}

/// Why a request is denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// No credential was presented.
    Missing,
    /// The credential is invalid, expired, of the wrong kind or for another tenant.
    Invalid(&'static str),
    /// The credential lacks a required scope.
    Scope,
    /// The token is not for an organization.
    Organization,
    /// The person lacks a required permission.
    Permission,
}

impl Denied {
    /// Short reason for logs and metrics.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Invalid(reason) => reason,
            Self::Scope => "insufficient_scope",
            Self::Organization => "organization_required",
            Self::Permission => "insufficient_permission",
        }
    }
}

#[derive(Debug)]
struct Directory {
    config: DirectoryConfig,
    keys: Arc<JwksCache>,
    introspector: Option<Arc<Introspector>>,
}

/// API keys, directories and identity keys of one configuration version.
#[derive(Debug, Default)]
pub struct AuthTables {
    api_keys: HashMap<String, ApiKeyConfig>,
    directories: HashMap<String, Directory>,
    identity_keys: Vec<IdentityKey>,
    sign_in: Option<PostClient>,
}

enum Credential<'a> {
    ApiKey(&'a str, HeaderName),
    Token(&'a str),
}

fn credential(headers: &HeaderMap) -> Option<Credential<'_>> {
    if let Some(key) = headers.get(&X_API_KEY).and_then(|v| v.to_str().ok()) {
        return Some(Credential::ApiKey(key.trim(), X_API_KEY.clone()));
    }
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.starts_with(API_KEY_PREFIX) {
        Some(Credential::ApiKey(token, AUTHORIZATION))
    } else {
        Some(Credential::Token(token))
    }
}

/// Lower-case hex SHA-256 (the form API key hashes are stored in).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A configured key as JWK.
fn token_key(key: &opngw_core::auth::TokenKey) -> jwt::Jwk {
    jwt::Jwk {
        kty: "EC".into(),
        kid: Some(key.kid.clone()),
        use_: Some("sig".into()),
        n: None,
        e: None,
        crv: Some("P-256".into()),
        x: Some(key.x.clone()),
        y: Some(key.y.clone()),
    }
}

fn has_scopes(granted: &[String], required: &[String]) -> bool {
    required.iter().all(|r| granted.contains(r))
}

impl AuthTables {
    /// Builds the tables of a new configuration; JWKS caches of unchanged `jwks_uri`s are reused.
    #[must_use]
    pub fn build(
        api_keys: &[ApiKeyConfig],
        directories: &[DirectoryConfig],
        identity_keys: &[IdentityKey],
        previous: Option<&Self>,
        clients: &IdpClients,
    ) -> Self {
        let directories = directories
            .iter()
            .map(|config| {
                let fixed = (!config.keys.is_empty()).then(|| {
                    Arc::new(JwksCache::with_keys(
                        config.jwks_uri.clone(),
                        clients.jwks.clone(),
                        jwt::JwkSet {
                            keys: config.keys.iter().map(token_key).collect(),
                        },
                    ))
                });
                let keys = fixed
                    .or_else(|| {
                        previous
                            .and_then(|p| {
                                p.directories.values().find(|d| {
                                    d.config.keys.is_empty() && d.keys.uri() == config.jwks_uri
                                })
                            })
                            .map(|d| Arc::clone(&d.keys))
                    })
                    .unwrap_or_else(|| {
                        Arc::new(JwksCache::new(
                            config.jwks_uri.clone(),
                            clients.jwks.clone(),
                        ))
                    });
                // Same endpoint, client and secret: keep the introspector and its cache.
                let introspector = config.introspection.as_ref().map(|i| {
                    previous
                        .and_then(|p| {
                            p.directories
                                .values()
                                .filter_map(|d| d.introspector.as_ref())
                                .find(|x| x.config() == i)
                        })
                        .map_or_else(
                            || {
                                Arc::new(Introspector::new(
                                    i.clone(),
                                    clients.post.clone(),
                                    Arc::clone(&clients.secrets),
                                ))
                            },
                            Arc::clone,
                        )
                });
                (
                    config.name.clone(),
                    Directory {
                        config: config.clone(),
                        keys,
                        introspector,
                    },
                )
            })
            .collect();
        Self {
            api_keys: api_keys.iter().map(|k| (k.id.clone(), k.clone())).collect(),
            directories,
            identity_keys: identity_keys.to_vec(),
            sign_in: Some(clients.sign_in.clone()),
        }
    }

    /// Replaces the key set of a directory (tests, fixed keys).
    pub fn set_directory_keys(&mut self, directory: &str, keys: Arc<JwksCache>) {
        if let Some(d) = self.directories.get_mut(directory) {
            d.keys = keys;
        }
    }

    /// Identity keys of all gateways from the snapshot.
    #[must_use]
    pub fn identity_keys(&self) -> &[IdentityKey] {
        &self.identity_keys
    }

    /// Configured issuer URL of a directory, if present.
    #[must_use]
    pub fn directory_issuer(&self, directory: &str) -> Option<&str> {
        self.directories
            .get(directory)
            .map(|d| d.config.issuer.as_str())
    }

    /// Configuration of a directory.
    #[must_use]
    pub fn directory(&self, directory: &str) -> Option<&DirectoryConfig> {
        self.directories.get(directory).map(|d| &d.config)
    }

    /// Client for the token endpoints of user directories.
    #[must_use]
    pub const fn sign_in_client(&self) -> Option<&PostClient> {
        self.sign_in.as_ref()
    }

    /// Verifies an ID token of `directory` for `client_id` and returns its claims (Zero Trust
    /// sign-in, ADR-0112).
    ///
    /// # Errors
    ///
    /// Returns [`Denied`] when the directory is unknown, belongs to another tenant, or the token is
    /// invalid.
    pub async fn verify_id_token(
        &self,
        directory: &str,
        tenant: Option<&str>,
        token: &str,
        client_id: &str,
        now: u64,
    ) -> Result<serde_json::Value, Denied> {
        self.verify_for(directory, tenant, token, &[client_id.to_owned()], now)
            .await
    }

    /// Verifies a JWT against `directory` and returns its raw claims and issuer (for Zero Trust IAP).
    ///
    /// # Errors
    ///
    /// Returns [`Denied`] when the directory is unknown, belongs to another tenant, or the token is invalid.
    pub async fn verify_directory_jwt(
        &self,
        directory: &str,
        tenant: Option<&str>,
        token: &str,
        now: u64,
    ) -> Result<(serde_json::Value, String), Denied> {
        let audiences = self
            .directories
            .get(directory)
            .map_or_else(Vec::new, |d| d.config.audiences.clone());
        let claims = self
            .verify_for(directory, tenant, token, &audiences, now)
            .await?;
        let issuer = self
            .directory_issuer(directory)
            .unwrap_or_default()
            .to_owned();
        Ok((claims, issuer))
    }

    async fn verify_for(
        &self,
        directory: &str,
        tenant: Option<&str>,
        token: &str,
        audiences: &[String],
        now: u64,
    ) -> Result<serde_json::Value, Denied> {
        let dir = self
            .directories
            .get(directory)
            .ok_or(Denied::Invalid("unknown_directory"))?;
        if dir.config.tenant.as_deref() != tenant {
            return Err(Denied::Invalid("wrong_tenant"));
        }
        let invalid = |e: jwt::TokenError| {
            tracing::debug!(error = %e, directory = %dir.config.name, "zero_trust token rejected");
            Denied::Invalid("invalid_token")
        };
        let unverified = jwt::decode(token).map_err(invalid)?;
        if !dir.config.algorithms.contains(&unverified.alg) {
            return Err(invalid(jwt::TokenError::Algorithm));
        }
        let key = dir
            .keys
            .key(unverified.kid.as_deref())
            .await
            .ok_or_else(|| invalid(jwt::TokenError::UnknownKey))?;
        jwt::verify_signature(&unverified, &key).map_err(invalid)?;
        let _ = jwt::validate_claims(&unverified, &dir.config.issuer, audiences, now)
            .map_err(invalid)?;
        Ok(unverified.claims().clone())
    }

    /// Decides whether a request may use a route. `Ok(None)` means public route.
    ///
    /// # Errors
    ///
    /// Returns why the request is denied.
    pub async fn authenticate(
        &self,
        access: &RouteAccess,
        tenant: Option<&str>,
        headers: &HeaderMap,
        now: u64,
    ) -> Result<Option<Principal>, Denied> {
        let empty = crate::mtls::ConsumerClients::default();
        self.authenticate_with_mtls(access, tenant, headers, None, &empty, now)
            .await
    }

    /// Decides whether a request may use a route, including optional/required consumer mTLS.
    ///
    /// # Errors
    ///
    /// Returns why the request is denied.
    pub async fn authenticate_with_mtls(
        &self,
        access: &RouteAccess,
        tenant: Option<&str>,
        headers: &HeaderMap,
        client_cert: Option<&crate::mtls::ClientCert>,
        clients: &crate::mtls::ConsumerClients,
        now: u64,
    ) -> Result<Option<Principal>, Denied> {
        if access.public {
            return Ok(None);
        }
        if let Some(mtls_rule) = &access.mtls {
            let cert = client_cert.ok_or(Denied::Missing)?;
            clients
                .verify_for_tenant(tenant, cert)
                .map_err(Denied::Invalid)?;
            if !cert.matches_subject(&mtls_rule.subjects) {
                return Err(Denied::Invalid("certificate_subject"));
            }
            if access.api_key.is_none() && access.oauth.is_none() {
                let id = cert.identity();
                return Ok(Some(Principal {
                    method: Method::Mtls,
                    subject: format!("cert:{id}"),
                    tenant: tenant.map(str::to_owned),
                    key_id: None,
                    client_id: Some(id),
                    issuer: None,
                    organization: None,
                    permissions: Vec::new(),
                    scopes: Vec::new(),
                    credential_header: None,
                }));
            }
        }
        match credential(headers) {
            None => Err(Denied::Missing),
            Some(Credential::ApiKey(key, header)) => {
                let rule = access
                    .api_key
                    .as_ref()
                    .ok_or(Denied::Invalid("api_key_not_accepted"))?;
                let principal = self.api_key(key, header, tenant, now)?;
                if has_scopes(&principal.scopes, &rule.scopes) {
                    Ok(Some(principal))
                } else {
                    Err(Denied::Scope)
                }
            }
            Some(Credential::Token(token)) => {
                let rule = access
                    .oauth
                    .as_ref()
                    .ok_or(Denied::Invalid("token_not_accepted"))?;
                let directory = self
                    .directories
                    .get(&rule.directory)
                    .ok_or(Denied::Invalid("unknown_directory"))?;
                let principal = Self::token(directory, token, tenant, now).await?;
                if !has_scopes(&principal.scopes, &rule.scopes) {
                    Err(Denied::Scope)
                } else if rule.organization && principal.organization.is_none() {
                    Err(Denied::Organization)
                } else if !has_scopes(&principal.permissions, &rule.permissions) {
                    Err(Denied::Permission)
                } else {
                    Ok(Some(principal))
                }
            }
        }
    }

    fn api_key(
        &self,
        key: &str,
        header: HeaderName,
        tenant: Option<&str>,
        now: u64,
    ) -> Result<Principal, Denied> {
        let invalid = Denied::Invalid("invalid_api_key");
        // opngw_<env>_<id>_<secret>; the secret is base64url and may itself contain '_'.
        let mut parts = key.splitn(4, '_');
        let (Some("opngw"), Some("live" | "test"), Some(id), Some(secret)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid);
        };
        let config = self.api_keys.get(id).ok_or(invalid)?;
        let hash = sha256_hex(secret.as_bytes());
        if hash != config.sha256 {
            return Err(invalid);
        }
        if config.expires_at.is_some_and(|exp| now >= exp) {
            return Err(Denied::Invalid("expired_api_key"));
        }
        if config.tenant.as_deref() != tenant {
            return Err(invalid);
        }
        Ok(Principal {
            method: Method::ApiKey,
            subject: format!("key:{id}"),
            tenant: tenant.map(str::to_owned),
            key_id: Some(id.to_owned()),
            client_id: None,
            issuer: None,
            organization: None,
            permissions: Vec::new(),
            scopes: config.scopes.clone(),
            credential_header: Some(header),
        })
    }

    async fn token(
        directory: &Directory,
        token: &str,
        tenant: Option<&str>,
        now: u64,
    ) -> Result<Principal, Denied> {
        let invalid = |e: jwt::TokenError| {
            tracing::debug!(error = %e, directory = %directory.config.name, "access token rejected");
            Denied::Invalid("invalid_token")
        };
        // Opaque tokens (not header.payload.signature) go to the introspection endpoint.
        if let (Some(introspector), false) =
            (&directory.introspector, token.split('.').count() == 3)
        {
            let claims = introspector
                .introspect(
                    token,
                    &directory.config.issuer,
                    &directory.config.audiences,
                    now,
                )
                .await
                .map_err(|reason| {
                    tracing::debug!(reason, directory = %directory.config.name, "opaque token rejected");
                    Denied::Invalid(reason)
                })?;
            return Ok(Principal {
                method: Method::OAuth,
                subject: claims
                    .subject
                    .clone()
                    .or_else(|| claims.client_id.clone())
                    .unwrap_or_default(),
                tenant: tenant.map(str::to_owned),
                key_id: None,
                client_id: claims.client_id,
                issuer: Some(directory.config.issuer.clone()),
                organization: None,
                permissions: Vec::new(),
                scopes: claims.scopes,
                credential_header: Some(AUTHORIZATION),
            });
        }
        let unverified = jwt::decode(token).map_err(invalid)?;
        if !directory.config.algorithms.contains(&unverified.alg) {
            return Err(invalid(jwt::TokenError::Algorithm));
        }
        let key = directory
            .keys
            .key(unverified.kid.as_deref())
            .await
            .ok_or_else(|| invalid(jwt::TokenError::UnknownKey))?;
        jwt::verify_signature(&unverified, &key).map_err(invalid)?;
        let claims = jwt::validate_claims(
            &unverified,
            &directory.config.issuer,
            &directory.config.audiences,
            now,
        )
        .map_err(invalid)?;
        let subject = claims
            .subject
            .clone()
            .or_else(|| claims.client_id.clone())
            .unwrap_or_default();
        Ok(Principal {
            method: Method::OAuth,
            subject,
            tenant: tenant.map(str::to_owned),
            key_id: None,
            client_id: claims.client_id,
            issuer: Some(directory.config.issuer.clone()),
            organization: claims.organization,
            permissions: claims.permissions,
            scopes: claims.scopes,
            credential_header: Some(AUTHORIZATION),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use opngw_core::auth::{OAuthRule, ScopeRule};
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;
    // SHA-256 of "s3cr3t-part_with_underscore".
    fn sha(secret: &str) -> String {
        sha256_hex(secret.as_bytes())
    }

    fn tables() -> (AuthTables, ring::signature::Ed25519KeyPair) {
        let keys = vec![
            ApiKeyConfig {
                id: "key1abcd".into(),
                tenant: Some("t1".into()),
                sha256: sha("s3cr3t-part_with_underscore"),
                scopes: vec!["users:read".into()],
                expires_at: None,
            },
            ApiKeyConfig {
                id: "oldkey12".into(),
                tenant: Some("t1".into()),
                sha256: sha("old"),
                scopes: vec![],
                expires_at: Some(NOW - 1),
            },
        ];
        let dir = DirectoryConfig {
            name: "corp".into(),
            tenant: Some("t1".into()),
            issuer: "https://idp/".into(),
            jwks_uri: "https://idp/jwks".into(),
            audiences: vec!["api://users".into()],
            algorithms: vec!["EdDSA".into()],
            introspection: None,
            keys: Vec::new(),
            sign_in: None,
            revoked: Vec::new(),
        };
        let clients = IdpClients::new(&[]);
        let client = clients.jwks.clone();
        let mut tables = AuthTables::build(&keys, &[dir], &[], None, &clients);
        let (signing, jwk) = jwt::test_util::ed25519("k1");
        let cache = JwksCache::with_keys(
            "https://idp/jwks".into(),
            client,
            jwt::JwkSet { keys: vec![jwk] },
        );
        tables.set_directory_keys("corp", Arc::new(cache));
        (tables, signing)
    }

    fn access(scopes: &[&str]) -> RouteAccess {
        let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
        RouteAccess {
            public: false,
            api_key: Some(ScopeRule {
                scopes: scopes.clone(),
            }),
            oauth: Some(OAuthRule {
                directory: "corp".into(),
                scopes,
                permissions: Vec::new(),
                organization: false,
            }),
            mtls: None,
            zero_trust: None,
        }
    }

    fn with(name: &HeaderName, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name.clone(), HeaderValue::from_str(value).unwrap());
        h
    }

    #[tokio::test]
    async fn api_keys() {
        let (t, _) = tables();
        let key = "opngw_live_key1abcd_s3cr3t-part_with_underscore";
        let p = t
            .authenticate(
                &access(&["users:read"]),
                Some("t1"),
                &with(&X_API_KEY, key),
                NOW,
            )
            .await;
        assert_eq!(p.unwrap().unwrap().key_id.as_deref(), Some("key1abcd"));
        let bearer = with(&AUTHORIZATION, &format!("Bearer {key}"));
        assert!(
            t.authenticate(&access(&[]), Some("t1"), &bearer, NOW)
                .await
                .is_ok()
        );

        let wrong = with(&X_API_KEY, "opngw_live_key1abcd_wrong"); // gitleaks:allow (test fixture)
        assert_eq!(
            t.authenticate(&access(&[]), Some("t1"), &wrong, NOW).await,
            Err(Denied::Invalid("invalid_api_key"))
        );
        assert_eq!(
            t.authenticate(&access(&[]), Some("t2"), &with(&X_API_KEY, key), NOW)
                .await,
            Err(Denied::Invalid("invalid_api_key")),
            "keys only work for their tenant"
        );
        assert_eq!(
            t.authenticate(
                &access(&["users:write"]),
                Some("t1"),
                &with(&X_API_KEY, key),
                NOW
            )
            .await,
            Err(Denied::Scope)
        );
        let expired = with(&X_API_KEY, "opngw_live_oldkey12_old"); // gitleaks:allow (test fixture)
        assert_eq!(
            t.authenticate(&access(&[]), Some("t1"), &expired, NOW)
                .await,
            Err(Denied::Invalid("expired_api_key"))
        );
        assert_eq!(
            t.authenticate(&access(&[]), Some("t1"), &HeaderMap::new(), NOW)
                .await,
            Err(Denied::Missing)
        );

        let only_oauth = RouteAccess {
            api_key: None,
            ..access(&[])
        };
        assert_eq!(
            t.authenticate(&only_oauth, Some("t1"), &with(&X_API_KEY, key), NOW)
                .await,
            Err(Denied::Invalid("api_key_not_accepted"))
        );
    }

    #[tokio::test]
    async fn access_tokens() {
        let (t, signing) = tables();
        let claims = json!({ "iss": "https://idp/", "aud": "api://users", "sub": "u1", "exp": NOW + 60, "scope": "users:read" });
        let token = jwt::test_util::sign_ed25519(&signing, "k1", &claims);
        let h = with(&AUTHORIZATION, &format!("Bearer {token}"));
        let p = t
            .authenticate(&access(&["users:read"]), Some("t1"), &h, NOW)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((p.method, p.subject.as_str()), (Method::OAuth, "u1"));
        assert_eq!(
            t.authenticate(&access(&["admin"]), Some("t1"), &h, NOW)
                .await,
            Err(Denied::Scope)
        );

        let (other, _) = jwt::test_util::ed25519("k1");
        let forged = jwt::test_util::sign_ed25519(&other, "k1", &claims);
        let h = with(&AUTHORIZATION, &format!("Bearer {forged}"));
        assert_eq!(
            t.authenticate(&access(&[]), Some("t1"), &h, NOW).await,
            Err(Denied::Invalid("invalid_token"))
        );
    }

    #[tokio::test]
    async fn public_routes_need_no_credentials() {
        let (t, _) = tables();
        let public = RouteAccess {
            public: true,
            ..RouteAccess::default()
        };
        assert_eq!(
            t.authenticate(&public, None, &HeaderMap::new(), NOW).await,
            Ok(None)
        );
        let none = RouteAccess::default();
        assert_eq!(
            t.authenticate(&none, None, &HeaderMap::new(), NOW).await,
            Err(Denied::Missing),
            "default-deny"
        );
    }

    #[tokio::test]
    async fn organizations_and_permissions() {
        let (t, signing) = tables();
        let mut access = access(&[]);
        if let Some(oauth) = &mut access.oauth {
            oauth.organization = true;
            oauth.permissions = vec!["invoices:read".into()];
        }
        let call = async |extra: serde_json::Value| {
            let mut claims = json!({ "iss": "https://idp/", "aud": "api://users",
                "sub": "u1", "exp": NOW + 60 });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let token = jwt::test_util::sign_ed25519(&signing, "k1", &claims);
            t.authenticate(
                &access,
                Some("t1"),
                &with(&AUTHORIZATION, &format!("Bearer {token}")),
                NOW,
            )
            .await
        };
        assert_eq!(call(json!({})).await, Err(Denied::Organization));
        assert_eq!(
            call(json!({ "permissions": ["invoices:read"] })).await,
            Err(Denied::Organization)
        );
        // Permissions are a list; scopes do not count as permissions.
        for permissions in [json!([]), json!("invoices:read"), json!(["invoices"])] {
            let claims = json!({ "org_id": "o1", "permissions": permissions,
                "scope": "invoices:read" });
            assert_eq!(call(claims).await, Err(Denied::Permission));
        }
        let p = call(json!({ "org_id": "o1", "permissions": ["a", "invoices:read"] }))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.organization.as_deref(), Some("o1"));
        assert_eq!(p.permissions, ["a", "invoices:read"]);
    }
}
