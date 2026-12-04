//! OpenID Connect client for console sign-in: discovery, authorization code flow with PKCE, ID
//! token validation (signature via the IdP's JWKS, issuer, audience, lifetime, nonce).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use opngw_identity::jwt::{self, JwkSet};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use url::Url;

use super::OidcConfig;

const MAX_RESPONSE: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

/// Errors of the OIDC flow (details are logged, users see a generic message).
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The IdP could not be reached or answered with an error.
    #[error("identity provider unavailable: {0}")]
    Unavailable(String),
    /// The IdP's answer is not acceptable (signature, issuer, audience, nonce, ...).
    #[error("invalid answer of the identity provider: {0}")]
    Invalid(String),
}

/// Checks an IdP URL: HTTPS, or HTTP for loopback addresses (tests, local IdPs).
///
/// # Errors
///
/// Returns a message if the URL is not acceptable.
pub fn check_url(url: &str) -> Result<Url, String> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid URL {url:?}: {e}"))?;
    let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if loopback => Ok(parsed),
        _ => Err(format!("{url:?} must use https")),
    }
}

/// Endpoints from `/.well-known/openid-configuration`.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    /// Must equal the configured issuer.
    pub issuer: String,
    /// Where the browser is sent.
    pub authorization_endpoint: String,
    /// Where the code is exchanged.
    pub token_endpoint: String,
    /// Signing keys of ID tokens.
    pub jwks_uri: String,
}

/// Validated identity from an ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Stable subject (`sub`).
    pub subject: String,
    /// Addresses the token names for the account (`email`, `preferred_username`, `upn`), lower case.
    pub emails: Vec<String>,
    /// The `email` claim alone, unless marked unverified (just-in-time members need it).
    pub email: Option<String>,
    /// The provider explicitly asserted `email_verified: true`.
    pub verified_email: bool,
    /// Display name (`name`).
    pub name: Option<String>,
    /// Groups of the person; `None` if the token does not say (no such claim).
    pub groups: Option<Vec<String>>,
    /// Other claims or attributes as text (attribute mapping, ADR-0109).
    pub attributes: std::collections::BTreeMap<String, Vec<String>>,
}

/// Random value for `state`, `nonce` and the PKCE verifier (256 bit, base64url).
#[must_use]
pub fn random() -> String {
    let mut bytes = [0u8; 32];
    let _ = SystemRandom::new().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// PKCE `S256` challenge of a verifier.
#[must_use]
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
}

/// Parameters of one authorization request.
#[derive(Debug)]
pub struct AuthRequest<'a> {
    /// Console callback URL.
    pub redirect_uri: &'a str,
    /// `state`.
    pub state: &'a str,
    /// `nonce`.
    pub nonce: &'a str,
    /// PKCE verifier (only its challenge is sent).
    pub verifier: &'a str,
    /// E-mail address entered by the user.
    pub login_hint: &'a str,
}

/// HTTP(S) client for the IdP's endpoints.
#[derive(Debug, Clone)]
pub struct Client {
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Default for Client {
    fn default() -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
        }
    }
}

impl Client {
    async fn send(&self, request: Request<Full<Bytes>>) -> Result<Bytes, OidcError> {
        let unavailable = |e: &dyn std::fmt::Display| OidcError::Unavailable(e.to_string());
        check_url(&request.uri().to_string()).map_err(|e| unavailable(&e))?;
        let (status, body) = tokio::time::timeout(TIMEOUT, async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| unavailable(&e))?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| unavailable(&e))?
                .to_bytes();
            Ok::<_, OidcError>((status, body))
        })
        .await
        .map_err(|e| unavailable(&e))??;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
            return Err(OidcError::Unavailable(format!("HTTP {status}: {text}")));
        }
        Ok(body)
    }

    /// Loads a JSON document (HTTPS, or HTTP on loopback).
    pub(crate) async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        url: &str,
    ) -> Result<T, OidcError> {
        let request = Request::get(url)
            .header(header::ACCEPT, "application/json")
            .body(Full::default())
            .map_err(|e| OidcError::Unavailable(e.to_string()))?;
        let body = self.send(request).await?;
        serde_json::from_slice(&body).map_err(|e| OidcError::Invalid(e.to_string()))
    }

    /// Loads the IdP's endpoints; the announced issuer must equal the configured one.
    ///
    /// # Errors
    ///
    /// Returns an error if the document cannot be loaded or names another issuer.
    pub async fn discover(&self, config: &OidcConfig) -> Result<Discovery, OidcError> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            config.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = self.get_json(&url).await?;
        if discovery.issuer != config.issuer {
            return Err(OidcError::Invalid(format!(
                "discovery names issuer {:?}",
                discovery.issuer
            )));
        }
        for endpoint in [
            &discovery.authorization_endpoint,
            &discovery.token_endpoint,
            &discovery.jwks_uri,
        ] {
            check_url(endpoint).map_err(OidcError::Invalid)?;
        }
        Ok(discovery)
    }

    /// Exchanges the authorization code for the ID token and validates it.
    ///
    /// # Errors
    ///
    /// Returns an error if the exchange fails or the ID token is not acceptable.
    pub async fn finish(
        &self,
        discovery: &Discovery,
        config: &OidcConfig,
        secret: Option<&str>,
        code: &str,
        request: &AuthRequest<'_>,
        now: u64,
    ) -> Result<Identity, OidcError> {
        // The serializer is not `Send`; build the body before the first await.
        let form = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", request.redirect_uri)
                .append_pair("client_id", &config.client_id)
                .append_pair("code_verifier", request.verifier);
            if let Some(secret) = secret {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };
        let token_request = Request::builder()
            .method(Method::POST)
            .uri(&discovery.token_endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::from(form)))
            .map_err(|e| OidcError::Unavailable(e.to_string()))?;
        let body = self.send(token_request).await?;
        let response: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| OidcError::Invalid(e.to_string()))?;
        let id_token = response["id_token"]
            .as_str()
            .ok_or_else(|| OidcError::Invalid("no id_token in the token response".into()))?;
        let keys: JwkSet = self.get_json(&discovery.jwks_uri).await?;
        validate(id_token, &keys, discovery, config, request.nonce, now)
    }
}

/// Builds the URL the browser is sent to.
///
/// # Errors
///
/// Returns an error if the authorization endpoint is not a valid URL.
pub fn authorization_url(
    discovery: &Discovery,
    config: &OidcConfig,
    request: &AuthRequest<'_>,
) -> Result<String, OidcError> {
    let mut url = Url::parse(&discovery.authorization_endpoint)
        .map_err(|e| OidcError::Invalid(e.to_string()))?;
    let mut scopes = vec!["openid".to_owned()];
    scopes.extend(config.scopes.iter().filter(|s| *s != "openid").cloned());
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", request.redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", request.state)
        .append_pair("nonce", request.nonce)
        .append_pair("code_challenge", &challenge(request.verifier))
        .append_pair("code_challenge_method", "S256")
        .append_pair("login_hint", request.login_hint);
    Ok(url.into())
}

/// The groups of a claim: a list of names, or a single name. Anything else says nothing; a list with
/// other values is not trusted in part.
fn groups(claim: &serde_json::Value) -> Option<Vec<String>> {
    match claim {
        serde_json::Value::String(group) => Some(vec![group.clone()]),
        serde_json::Value::Array(groups) => groups
            .iter()
            .map(|g| g.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// Validates an ID token: signature (JWKS), issuer, audience, lifetime, nonce, subject.
///
/// # Errors
///
/// Returns the first failing check.
pub fn validate(
    id_token: &str,
    keys: &JwkSet,
    discovery: &Discovery,
    config: &OidcConfig,
    nonce: &str,
    now: u64,
) -> Result<Identity, OidcError> {
    let invalid = |e: &dyn std::fmt::Display| OidcError::Invalid(e.to_string());
    let token = jwt::decode(id_token).map_err(|e| invalid(&e))?;
    let key = jwt::select_key(keys, token.kid.as_deref())
        .ok_or_else(|| OidcError::Invalid("unknown signing key".into()))?;
    jwt::verify_signature(&token, key).map_err(|e| invalid(&e))?;
    let claims = jwt::validate_claims(
        &token,
        &discovery.issuer,
        std::slice::from_ref(&config.client_id),
        now,
    )
    .map_err(|e| invalid(&e))?;
    if token.claims()["nonce"].as_str() != Some(nonce) {
        return Err(OidcError::Invalid("nonce mismatch".into()));
    }
    let subject = claims
        .subject
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcError::Invalid("no subject".into()))?;
    let c = token.claims();
    let multiple_audiences = c["aud"].as_array().is_some_and(|aud| aud.len() > 1);
    if (multiple_audiences || c.get("azp").is_some())
        && c["azp"].as_str() != Some(&config.client_id)
    {
        return Err(OidcError::Invalid("authorized party mismatch".into()));
    }
    // An `email` the IdP marks as unverified is ignored.
    let email = (c["email_verified"] != serde_json::Value::Bool(false))
        .then(|| c["email"].as_str())
        .flatten();
    let emails = [email, c["preferred_username"].as_str(), c["upn"].as_str()]
        .into_iter()
        .flatten()
        .map(str::to_ascii_lowercase)
        .collect();
    let name = c["name"]
        .as_str()
        .map(|n| n.trim().chars().take(100).collect::<String>())
        .filter(|n| !n.is_empty());
    Ok(Identity {
        subject,
        emails,
        email: email.map(str::to_ascii_lowercase),
        verified_email: c["email_verified"].as_bool() == Some(true) && email.is_some(),
        name,
        groups: groups(&c[config.groups_claim.as_str()]),
        attributes: claim_texts(c),
    })
}

/// Claims that are text, numbers, Booleans or lists of them, as text (at most 100 claims).
fn claim_texts(claims: &serde_json::Value) -> std::collections::BTreeMap<String, Vec<String>> {
    let text = |value: &serde_json::Value| match value {
        serde_json::Value::String(s) => Some(s.chars().take(500).collect()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    claims
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| {
            let values: Vec<String> = match value {
                serde_json::Value::Array(items) => {
                    items.iter().take(100).filter_map(text).collect()
                }
                other => text(other).into_iter().collect(),
            };
            (!values.is_empty()).then(|| (name.clone(), values))
        })
        .take(100)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_identity::jwt::test_util;

    fn setup() -> (
        ring::signature::Ed25519KeyPair,
        JwkSet,
        Discovery,
        OidcConfig,
    ) {
        let (key, jwk) = test_util::ed25519("k1");
        let discovery = Discovery {
            issuer: "https://idp.example".into(),
            authorization_endpoint: "https://idp.example/authorize".into(),
            token_endpoint: "https://idp.example/token".into(),
            jwks_uri: "https://idp.example/jwks".into(),
        };
        let config = OidcConfig {
            issuer: discovery.issuer.clone(),
            client_id: "console".into(),
            scopes: vec![],
            groups_claim: "groups".into(),
        };
        (key, JwkSet { keys: vec![jwk] }, discovery, config)
    }

    fn claims(nonce: &str) -> serde_json::Value {
        serde_json::json!({ "iss": "https://idp.example", "aud": "console", "sub": "abc", "nonce": nonce,
            "exp": 2_000_000_000u64, "email": "Ada@Example.com", "email_verified": true, "preferred_username": "ada@corp.example" })
    }

    #[test]
    fn accepts_a_valid_token() {
        let (key, keys, discovery, config) = setup();
        let token = test_util::sign_ed25519(&key, "k1", &claims("n1"));
        let identity = validate(&token, &keys, &discovery, &config, "n1", 1_900_000_000).unwrap();
        assert_eq!(identity.subject, "abc");
        assert_eq!(identity.emails, ["ada@example.com", "ada@corp.example"]);
    }

    #[test]
    fn rejects_wrong_nonce_audience_and_unverified_email() {
        let (key, keys, discovery, config) = setup();
        let token = test_util::sign_ed25519(&key, "k1", &claims("n1"));
        assert!(validate(&token, &keys, &discovery, &config, "other", 1_900_000_000).is_err());
        let mut c = claims("n1");
        c["aud"] = "someone-else".into();
        assert!(
            validate(
                &test_util::sign_ed25519(&key, "k1", &c),
                &keys,
                &discovery,
                &config,
                "n1",
                1_900_000_000
            )
            .is_err()
        );
        let mut c = claims("n1");
        c["email_verified"] = false.into();
        c.as_object_mut().unwrap().remove("preferred_username");
        let identity = validate(
            &test_util::sign_ed25519(&key, "k1", &c),
            &keys,
            &discovery,
            &config,
            "n1",
            1_900_000_000,
        )
        .unwrap();
        assert_eq!(identity.emails, Vec::<String>::new());
    }

    #[test]
    fn authorization_url_uses_pkce() {
        let (_, _, discovery, config) = setup();
        let request = AuthRequest {
            redirect_uri: "https://console/cb",
            state: "s",
            nonce: "n",
            verifier: "v",
            login_hint: "a@b.c",
        };
        let url = Url::parse(&authorization_url(&discovery, &config, &request).unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge"], challenge("v"));
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["scope"], "openid");
        assert!(check_url("http://idp.example").is_err());
        assert!(check_url("http://127.0.0.1:9000").is_ok());
    }
}
