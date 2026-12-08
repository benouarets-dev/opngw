//! Reading from GitHub repositories (ADR-0058): the manifest of a repository that is imported as
//! an application. Public repositories need no token; private ones a token with read access to
//! the contents (a fine-grained token, later a GitHub App installation token).

use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

const TIMEOUT: Duration = Duration::from_secs(20);

/// A repository on GitHub, from its HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub owner: String,
    pub name: String,
}

impl Repository {
    /// Parses `https://github.com/<owner>/<name>[.git]`.
    #[must_use]
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://github.com/")?;
        let rest = rest.trim_end_matches('/');
        let rest = rest.strip_suffix(".git").unwrap_or(rest);
        let (owner, name) = rest.split_once('/')?;
        let valid = |part: &str| {
            !part.is_empty()
                && part.len() <= 100
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && part != "."
                && part != ".."
        };
        (valid(owner) && valid(name)).then(|| Self {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// Client for the GitHub REST API.
#[derive(Debug, Clone)]
pub struct GitHub {
    api: String,
    /// `https://github.com` (OAuth code exchange).
    web: String,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

/// Credentials of a GitHub App created from a manifest.
#[derive(Clone, serde::Deserialize)]
pub struct AppCredentials {
    pub id: i64,
    pub slug: String,
    pub html_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub webhook_secret: String,
    pub pem: String,
}

impl std::fmt::Debug for AppCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppCredentials")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .finish_non_exhaustive()
    }
}

/// A repository an installation can read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct InstalledRepository {
    pub full_name: String,
    pub html_url: String,
    pub default_branch: String,
    pub private: bool,
}

/// The `RS256` JWT a GitHub App authenticates with (valid for nine minutes).
///
/// # Errors
///
/// The key is not an RSA private key in PEM (PKCS#1 or PKCS#8).
pub fn app_jwt(app_id: i64, private_key_pem: &str, now: i64) -> Result<String, String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rustls_pki_types::PrivateKeyDer;
    use rustls_pki_types::pem::PemObject;

    let key = match PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())
        .map_err(|e| format!("GitHub App key: {e}"))?
    {
        PrivateKeyDer::Pkcs1(der) => ring::signature::RsaKeyPair::from_der(der.secret_pkcs1_der()),
        PrivateKeyDer::Pkcs8(der) => {
            ring::signature::RsaKeyPair::from_pkcs8(der.secret_pkcs8_der())
        }
        _ => return Err("GitHub App key: not an RSA key".into()),
    }
    .map_err(|e| format!("GitHub App key: {e}"))?;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::json!({ "iat": now - 60, "exp": now + 540, "iss": app_id.to_string() })
            .to_string(),
    );
    let message = format!("{header}.{claims}");
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "cannot sign the GitHub App token".to_owned())?;
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// A token for an installation of the installation's GitHub App (sealed key opened briefly).
///
/// # Errors
///
/// No app, an unreadable key, or GitHub refuses.
pub async fn app_installation_token(
    store: &dyn crate::store::GitHubStore,
    vault: &opngw_pki::vault::Vault,
    client: &GitHub,
    installation: i64,
) -> Result<String, String> {
    let app = store
        .github_app()
        .await
        .map_err(|e| e.to_string())?
        .ok_or("GitHub is not connected")?;
    let key = vault
        .open("github-app:private-key", &app.sealed_private_key)
        .map_err(|e| e.to_string())?;
    let key = String::from_utf8(key).map_err(|_| "invalid GitHub App key".to_owned())?;
    client
        .installation_token(app.app_id, &key, installation)
        .await
}

/// Checks `X-Hub-Signature-256` (`sha256=<hex>`) of a webhook body (constant time).
#[must_use]
pub fn webhook_signature_valid(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hex) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(expected) = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
    else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::verify(&key, body, &expected).is_ok()
}

impl GitHub {
    /// `api`: `https://api.github.com`, or a test server; `web` is `https://github.com`.
    #[must_use]
    pub fn with_web(api: &str, web: &str) -> Self {
        Self {
            web: web.trim_end_matches('/').to_owned(),
            ..Self::new(api)
        }
    }

    /// `api`: `https://api.github.com`, or a test server.
    #[must_use]
    pub fn new(api: &str) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            api: api.trim_end_matches('/').to_owned(),
            web: "https://github.com".into(),
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
        }
    }

    /// A JSON call; returns status and body.
    async fn json(
        &self,
        method: Method,
        url: &str,
        bearer: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Result<(StatusCode, serde_json::Value), String> {
        let mut request = Request::builder()
            .method(method)
            .uri(url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header(header::USER_AGENT, "opngw")
            .header("x-github-api-version", "2022-11-28");
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(value) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Full::from(value.to_string())
            }
            None => Full::default(),
        };
        let request = request.body(body).map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "GitHub did not answer in time".to_owned())?
            .map_err(|e| format!("GitHub: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .map_err(|e| format!("GitHub: {e}"))?
            .to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        Ok((status, value))
    }

    fn expect_ok(
        (status, value): (StatusCode, serde_json::Value),
    ) -> Result<serde_json::Value, String> {
        if status.is_success() {
            Ok(value)
        } else {
            let message = value["message"].as_str().unwrap_or("request failed");
            Err(format!(
                "GitHub answered HTTP {}: {message}",
                status.as_u16()
            ))
        }
    }

    /// Exchanges the code GitHub returns after creating an app from a manifest.
    ///
    /// # Errors
    ///
    /// Network failures, an expired or unknown code.
    pub async fn convert_manifest(&self, code: &str) -> Result<AppCredentials, String> {
        if !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("invalid code".into());
        }
        let url = format!("{}/app-manifests/{code}/conversions", self.api);
        let value = Self::expect_ok(self.json(Method::POST, &url, None, None).await?)?;
        serde_json::from_value(value).map_err(|e| format!("GitHub: {e}"))
    }

    /// A token for an installation (one hour), signed in as the app.
    ///
    /// # Errors
    ///
    /// Network failures, an invalid key, an unknown installation.
    pub async fn installation_token(
        &self,
        app_id: i64,
        private_key_pem: &str,
        installation: i64,
    ) -> Result<String, String> {
        let jwt = app_jwt(
            app_id,
            private_key_pem,
            crate::clock::now().unix_timestamp(),
        )?;
        let url = format!(
            "{}/app/installations/{installation}/access_tokens",
            self.api
        );
        let value = Self::expect_ok(self.json(Method::POST, &url, Some(&jwt), None).await?)?;
        value["token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "GitHub returned no token".into())
    }

    /// Exchanges an OAuth code (from the installation's setup redirect) for a user token.
    ///
    /// # Errors
    ///
    /// Network failures, an invalid or used code.
    pub async fn user_token(
        &self,
        client_id: &str,
        client_secret: &str,
        code: &str,
    ) -> Result<String, String> {
        let url = format!("{}/login/oauth/access_token", self.web);
        let body = serde_json::json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
        });
        let value = Self::expect_ok(self.json(Method::POST, &url, None, Some(&body)).await?)?;
        value["access_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| {
                value["error_description"]
                    .as_str()
                    .unwrap_or("GitHub did not confirm the sign-in")
                    .to_owned()
            })
    }

    /// Installations of the app the signed-in person can access: id and account login.
    ///
    /// # Errors
    ///
    /// Network failures, an invalid token.
    pub async fn user_installations(&self, user_token: &str) -> Result<Vec<(i64, String)>, String> {
        let url = format!("{}/user/installations?per_page=100", self.api);
        let value = Self::expect_ok(self.json(Method::GET, &url, Some(user_token), None).await?)?;
        Ok(value["installations"]
            .as_array()
            .map_or_else(Vec::new, |list| {
                list.iter()
                    .filter_map(|i| {
                        Some((
                            i["id"].as_i64()?,
                            i["account"]["login"].as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            }))
    }

    /// Repositories an installation token can read (first 100).
    ///
    /// # Errors
    ///
    /// Network failures, an invalid token.
    pub async fn installation_repositories(
        &self,
        token: &str,
    ) -> Result<Vec<InstalledRepository>, String> {
        let url = format!("{}/installation/repositories?per_page=100", self.api);
        let value = Self::expect_ok(self.json(Method::GET, &url, Some(token), None).await?)?;
        serde_json::from_value(value["repositories"].clone()).map_err(|e| format!("GitHub: {e}"))
    }

    /// The raw contents of a file; `None` if it does not exist (or the token cannot see it).
    ///
    /// # Errors
    ///
    /// Network failures and unexpected answers.
    pub async fn file(
        &self,
        repository: &Repository,
        reference: &str,
        path: &str,
        token: Option<&str>,
    ) -> Result<Option<String>, String> {
        let encode =
            |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
        let path: Vec<String> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(encode)
            .collect();
        let url = format!(
            "{}/repos/{}/{}/contents/{}?ref={}",
            self.api,
            repository.owner,
            repository.name,
            path.join("/"),
            encode(reference)
        );
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(header::ACCEPT, "application/vnd.github.raw+json")
            .header(header::USER_AGENT, "opngw")
            .header("x-github-api-version", "2022-11-28");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Full::default()).map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "GitHub did not answer in time".to_owned())?
            .map_err(|e| format!("GitHub: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), opngw_core::manifest::MAX_BYTES + 1)
            .collect()
            .await
            .map_err(|e| format!("GitHub: {e}"))?
            .to_bytes();
        match status {
            s if s.is_success() => String::from_utf8(bytes.to_vec())
                .map(Some)
                .map_err(|_| "the file is not UTF-8 text".to_owned()),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err("GitHub refused access (check the token)".into())
            }
            s => Err(format!("GitHub answered HTTP {}", s.as_u16())),
        }
    }

    /// The commit a branch, tag or commit points at now (its full SHA); `None` if the reference
    /// does not exist (or the token cannot see the repository).
    ///
    /// # Errors
    ///
    /// Network failures and unexpected answers.
    pub async fn commit(
        &self,
        repository: &Repository,
        reference: &str,
        token: Option<&str>,
    ) -> Result<Option<String>, String> {
        let encode =
            |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
        // A branch with slashes keeps them: GitHub matches the longest reference.
        let reference: Vec<String> = reference.split('/').map(encode).collect();
        let url = format!(
            "{}/repos/{}/{}/commits/{}",
            self.api,
            repository.owner,
            repository.name,
            reference.join("/")
        );
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(header::ACCEPT, "application/vnd.github.sha")
            .header(header::USER_AGENT, "opngw")
            .header("x-github-api-version", "2022-11-28");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Full::default()).map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "GitHub did not answer in time".to_owned())?
            .map_err(|e| format!("GitHub: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(|e| format!("GitHub: {e}"))?
            .to_bytes();
        match status {
            s if s.is_success() => {
                let sha = String::from_utf8_lossy(&bytes).trim().to_ascii_lowercase();
                if crate::git_refs::is_commit(&sha) {
                    Ok(Some(sha))
                } else {
                    Err("GitHub answered without a commit".into())
                }
            }
            // 422: no commit for the reference (e.g. an empty repository).
            StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY => Ok(None),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err("GitHub refused access (check the token)".into())
            }
            s => Err(format!("GitHub answered HTTP {}", s.as_u16())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signatures() {
        // Example from GitHub's documentation ("Validating webhook deliveries").
        let secret = b"It's a Secret to Everybody";
        let body = b"Hello, World!";
        let header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(webhook_signature_valid(secret, body, header));
        assert!(!webhook_signature_valid(secret, b"Hello, World?", header));
        assert!(!webhook_signature_valid(secret, body, "sha1=abc"));
        assert!(!webhook_signature_valid(secret, body, "sha256=zz"));
    }

    #[test]
    fn repository_urls() {
        assert_eq!(
            Repository::parse("https://github.com/benouarets-dev/manduo.git"),
            Some(Repository {
                owner: "benouarets-dev".into(),
                name: "manduo".into()
            })
        );
        assert!(Repository::parse("https://github.com/acme/shop/").is_some());
        assert!(Repository::parse("http://github.com/acme/shop").is_none());
        assert!(Repository::parse("https://gitlab.com/acme/shop").is_none());
        assert!(Repository::parse("https://github.com/acme").is_none());
        assert!(Repository::parse("https://github.com/acme/../x").is_none());
    }
}
