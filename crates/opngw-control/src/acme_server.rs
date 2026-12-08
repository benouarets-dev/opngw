//! Internal ACME server (RFC 8555) for targets: certificates from the tenant CA with standard
//! clients (certbot, lego, Caddy, cert-manager), ADR-0014.
//!
//! Accounts require external account binding with a key created in the console, which binds them
//! to a tenant. Identifiers are authorized by policy instead of challenges: only names and
//! addresses that are targets in the tenant's pools – the control plane usually cannot reach
//! internal targets for HTTP-01, and the binding key already proves who asks.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_pki::{KeySource, LeafRequest, Profile, export};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{AppState, AppStateRef, TENANT_CA, authority, revocation};
use crate::audit::AuditEntry;
use crate::clock;
use crate::store::{EabKey, Identifier, ServerAccount, ServerOrder, StoredCert};

pub mod platform;

/// Validity of issued certificates; clients renew at about two thirds.
const VALIDITY_DAYS: i64 = 30;
/// Lifetime of an unfinished order.
const ORDER_LIFETIME: time::Duration = time::Duration::hours(1);
const NONCE_LIFETIME: Duration = Duration::from_secs(3600);
const MAX_NONCES: usize = 10_000;
const MAX_IDENTIFIERS: usize = 20;

/// Routes of the ACME server (outside the CSRF guard of the management API: ACME requests are
/// authenticated by JWS signatures, not cookies).
pub fn router() -> Router<AppStateRef> {
    Router::new()
        .route("/acme/{tenant}/directory", get(directory))
        .route("/acme/{tenant}/new-nonce", get(new_nonce).head(new_nonce))
        .route("/acme/{tenant}/new-account", post(new_account))
        .route("/acme/{tenant}/new-order", post(new_order))
        .route("/acme/{tenant}/account/{id}", post(account))
        .route("/acme/{tenant}/order/{id}", post(order))
        .route("/acme/{tenant}/authz/{order}/{index}", post(authz))
        .route("/acme/{tenant}/challenge/{order}/{index}", post(challenge))
        .route("/acme/{tenant}/finalize/{id}", post(finalize))
        .route("/acme/{tenant}/certificate/{id}", post(certificate))
}

// ----------------------------------------------------------------------------- nonces

/// Issued nonces (single control plane instance; HA needs shared storage, M6).
static NONCES: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Mutex::default);

fn issue_nonce() -> String {
    let mut bytes = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut bytes);
    let nonce = URL_SAFE_NO_PAD.encode(bytes);
    let mut nonces = NONCES.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    if nonces.len() >= MAX_NONCES {
        nonces.retain(|_, at| now.duration_since(*at) < NONCE_LIFETIME);
    }
    if nonces.len() < MAX_NONCES {
        nonces.insert(nonce.clone(), now);
    }
    nonce
}

fn consume_nonce(nonce: &str) -> bool {
    NONCES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(nonce)
        .is_some_and(|at| at.elapsed() < NONCE_LIFETIME)
}

// ----------------------------------------------------------------------------- responses

/// An ACME error (RFC 8555 §6.7, RFC 7807).
#[derive(Debug)]
struct Problem {
    status: StatusCode,
    kind: &'static str,
    detail: String,
}

impl Problem {
    fn new(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            detail: detail.into(),
        }
    }
    fn malformed(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "malformed", detail)
    }
    fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", detail)
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "malformed", "not found")
    }
    fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serverInternal",
            "internal error",
        )
    }
}

impl<E: std::fmt::Display> From<E> for Problem
where
    E: Into<crate::store::StoreError>,
{
    fn from(err: E) -> Self {
        tracing::error!(error = %err, "ACME server store error");
        Self::internal()
    }
}

type AcmeResult<T> = Result<T, Problem>;

fn base(state: &AppState, tenant: Uuid) -> AcmeResult<String> {
    state
        .pki_public_url
        .as_ref()
        .map(|b| format!("{b}/acme/{tenant}"))
        .ok_or_else(|| {
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "serverInternal",
                "pki.public_url is not configured",
            )
        })
}

fn finish(mut response: Response, state: &AppState, tenant: Uuid) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(nonce) = HeaderValue::from_str(&issue_nonce()) {
        headers.insert("replay-nonce", nonce);
    }
    if let Ok(base) = base(state, tenant)
        && let Ok(link) = HeaderValue::from_str(&format!("<{base}/directory>;rel=\"index\""))
    {
        headers.insert(header::LINK, link);
    }
    response
}

fn respond(state: &AppState, tenant: Uuid, result: AcmeResult<Response>) -> Response {
    let response = result.unwrap_or_else(|p| {
        let body = json!({ "type": format!("urn:ietf:params:acme:error:{}", p.kind), "detail": p.detail, "status": p.status.as_u16() });
        let mut response = (p.status, body.to_string()).into_response();
        response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
        response
    });
    finish(response, state, tenant)
}

fn json_response(status: StatusCode, location: Option<&str>, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(location) = location.and_then(|l| HeaderValue::from_str(l).ok()) {
        headers.insert(header::LOCATION, location);
    }
    response
}

// ----------------------------------------------------------------------------- JWS

#[derive(Deserialize)]
struct Jws {
    protected: String,
    payload: String,
    signature: String,
}

fn b64(text: &str) -> AcmeResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Problem::malformed("invalid base64url"))
}

fn jwk_field<'a>(jwk: &'a Value, name: &str) -> AcmeResult<&'a str> {
    jwk[name]
        .as_str()
        .ok_or_else(|| Problem::malformed(format!("JWK without {name}")))
}

/// RFC 7638 thumbprint; also normalizes the key to its required members.
fn thumbprint(jwk: &Value) -> AcmeResult<(String, Value)> {
    let required: &[&str] = match jwk_field(jwk, "kty")? {
        "OKP" => &["crv", "kty", "x"],
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        _ => {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "badPublicKey",
                "unsupported key type",
            ));
        }
    };
    let mut canonical = String::from("{");
    let mut normalized = serde_json::Map::new();
    for (i, name) in required.iter().enumerate() {
        let value = jwk_field(jwk, name)?;
        if i > 0 {
            canonical.push(',');
        }
        let _ = write!(canonical, "\"{name}\":{}", Value::from(value));
        normalized.insert((*name).to_owned(), Value::from(value));
    }
    canonical.push('}');
    Ok((
        URL_SAFE_NO_PAD.encode(digest(&SHA256, canonical.as_bytes())),
        Value::Object(normalized),
    ))
}

/// Verifies a JWS signature with an account key.
fn verify_signature(alg: &str, jwk: &Value, message: &[u8], signature: &[u8]) -> AcmeResult<()> {
    let point = |jwk: &Value| -> AcmeResult<Vec<u8>> {
        let mut point = vec![0x04];
        point.extend(b64(jwk_field(jwk, "x")?)?);
        point.extend(b64(jwk_field(jwk, "y")?)?);
        Ok(point)
    };
    let kty = jwk_field(jwk, "kty")?;
    let crv = jwk["crv"].as_str();
    let result = match (alg, kty, crv) {
        ("ES256", "EC", Some("P-256")) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point(jwk)?).verify(message, signature)
        }
        ("ES384", "EC", Some("P-384")) => {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point(jwk)?).verify(message, signature)
        }
        ("EdDSA", "OKP", Some("Ed25519")) => {
            UnparsedPublicKey::new(&ED25519, b64(jwk_field(jwk, "x")?)?).verify(message, signature)
        }
        ("RS256", "RSA", _) => RsaPublicKeyComponents {
            n: b64(jwk_field(jwk, "n")?)?,
            e: b64(jwk_field(jwk, "e")?)?,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature),
        _ => {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "badSignatureAlgorithm",
                "supported: ES256, ES384, EdDSA, RS256",
            ));
        }
    };
    result.map_err(|_| Problem::malformed("invalid signature"))
}

/// A verified request: payload (empty for POST-as-GET) and the signer.
struct Verified {
    payload: Vec<u8>,
    /// Account (requests signed with `kid`).
    account: Option<ServerAccount>,
    /// Key (`newAccount`, signed with `jwk`).
    jwk: Option<Value>,
}

impl Verified {
    fn account(&self) -> AcmeResult<&ServerAccount> {
        self.account
            .as_ref()
            .ok_or_else(|| Problem::malformed("requests must be signed with the account URL (kid)"))
    }

    fn json<T: for<'de> Deserialize<'de>>(&self) -> AcmeResult<T> {
        serde_json::from_slice(&self.payload).map_err(|e| Problem::malformed(e.to_string()))
    }
}

/// Parses a flattened JWS posted to `url`: content type, protected header, `alg` and `url`.
fn parse_jws(url: &str, headers: &HeaderMap, body: &[u8]) -> AcmeResult<(Jws, Value, String)> {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/jose+json")
    {
        return Err(Problem::malformed(
            "content type must be application/jose+json",
        ));
    }
    let jws: Jws =
        serde_json::from_slice(body).map_err(|_| Problem::malformed("expected a flattened JWS"))?;
    let protected: Value = serde_json::from_slice(&b64(&jws.protected)?)
        .map_err(|_| Problem::malformed("invalid protected header"))?;
    let alg = protected["alg"]
        .as_str()
        .ok_or_else(|| Problem::malformed("missing alg"))?
        .to_owned();
    if protected["url"].as_str() != Some(url) {
        return Err(Problem::unauthorized(
            "url in the protected header does not match the request",
        ));
    }
    Ok((jws, protected, alg))
}

/// Verifies the signature with `jwk`, then consumes the nonce; returns the payload.
fn check_jws(jws: &Jws, protected: &Value, alg: &str, jwk: &Value) -> AcmeResult<Vec<u8>> {
    let message = format!("{}.{}", jws.protected, jws.payload);
    verify_signature(alg, jwk, message.as_bytes(), &b64(&jws.signature)?)?;
    // Checked after the signature, so that only signed requests consume nonces.
    let nonce = protected["nonce"].as_str().unwrap_or_default();
    if !consume_nonce(nonce) {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "badNonce",
            "invalid or reused nonce",
        ));
    }
    b64(&jws.payload)
}

/// Checks content type, signature, nonce and URL of a request to `{base}{path}`.
async fn verify(
    state: &AppState,
    tenant: Uuid,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> AcmeResult<Verified> {
    let base = base(state, tenant)?;
    let (jws, protected, alg) = parse_jws(&format!("{base}{path}"), headers, body)?;
    let (account, jwk) = match (protected.get("jwk"), protected["kid"].as_str()) {
        (Some(jwk), None) => (None, thumbprint(jwk)?.1),
        (None, Some(kid)) => {
            let id = kid
                .strip_prefix(&format!("{base}/account/"))
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or_else(|| {
                    Problem::new(
                        StatusCode::BAD_REQUEST,
                        "accountDoesNotExist",
                        "unknown account",
                    )
                })?;
            let account = state
                .acme_server
                .server_account(id)
                .await?
                .filter(|a| a.tenant_id == tenant)
                .ok_or_else(|| {
                    Problem::new(
                        StatusCode::BAD_REQUEST,
                        "accountDoesNotExist",
                        "unknown account",
                    )
                })?;
            let jwk: Value = serde_json::from_str(&account.jwk).map_err(|_| Problem::internal())?;
            (Some(account), jwk)
        }
        _ => return Err(Problem::malformed("exactly one of jwk and kid is required")),
    };
    let payload = check_jws(&jws, &protected, &alg, &jwk)?;
    Ok(Verified {
        payload,
        jwk: account.is_none().then_some(jwk),
        account,
    })
}

// ----------------------------------------------------------------------------- endpoints

async fn tenant_exists(state: &AppState, tenant: Uuid) -> AcmeResult<()> {
    match state.store.tenant(tenant).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(Problem::not_found()),
        Err(_) => Err(Problem::internal()),
    }
}

async fn directory(State(state): State<AppStateRef>, Path(tenant): Path<Uuid>) -> Response {
    let result = async {
        tenant_exists(&state, tenant).await?;
        let base = base(&state, tenant)?;
        Ok(json_response(
            StatusCode::OK,
            None,
            &json!({
                "newNonce": format!("{base}/new-nonce"),
                "newAccount": format!("{base}/new-account"),
                "newOrder": format!("{base}/new-order"),
                "meta": { "externalAccountRequired": true },
            }),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

async fn new_nonce(
    State(state): State<AppStateRef>,
    Path(tenant): Path<Uuid>,
    method: axum::http::Method,
) -> Response {
    let status = if method == axum::http::Method::HEAD {
        StatusCode::OK
    } else {
        StatusCode::NO_CONTENT
    };
    finish(status.into_response(), &state, tenant)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewAccount {
    #[serde(default)]
    only_return_existing: bool,
    external_account_binding: Option<Jws>,
}

fn account_body(state: &AppState, account: &ServerAccount) -> AcmeResult<(String, Value)> {
    let url = format!("{}/account/{}", base(state, account.tenant_id)?, account.id);
    Ok((url, json!({ "status": "valid" })))
}

async fn new_account(
    State(state): State<AppStateRef>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        tenant_exists(&state, tenant).await?;
        let request = verify(&state, tenant, "/new-account", &headers, &body).await?;
        let jwk = request
            .jwk
            .clone()
            .ok_or_else(|| Problem::malformed("newAccount must be signed with jwk"))?;
        let input: NewAccount = request.json()?;
        let (thumbprint, _) = thumbprint(&jwk)?;
        if let Some(existing) = state.acme_server.account_by_thumbprint(&thumbprint).await? {
            if existing.tenant_id != tenant {
                return Err(Problem::unauthorized(
                    "the key belongs to an account of another tenant",
                ));
            }
            let (url, body) = account_body(&state, &existing)?;
            return Ok(json_response(StatusCode::OK, Some(&url), &body));
        }
        if input.only_return_existing {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "accountDoesNotExist",
                "no account for this key",
            ));
        }
        let binding = input.external_account_binding.ok_or_else(|| {
            Problem::new(
                StatusCode::UNAUTHORIZED,
                "externalAccountRequired",
                "external account binding required",
            )
        })?;
        let eab_id = verify_binding(&state, tenant, &binding, &jwk).await?;
        let account = ServerAccount {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            eab_id,
            thumbprint,
            jwk: jwk.to_string(),
            created_at: clock::now(),
        };
        let entry = AuditEntry::new(
            None,
            "acme_account.create",
            format!("acme_account:{}", account.id),
        )
        .tenant(tenant)
        .after(json!({ "eab": eab_id }));
        state
            .acme_server
            .create_server_account(&account, entry)
            .await?;
        let (url, body) = account_body(&state, &account)?;
        Ok(json_response(StatusCode::CREATED, Some(&url), &body))
    }
    .await;
    respond(&state, tenant, result)
}

/// Verifies the external account binding (HS256 JWS over the account key, RFC 8555 §7.3.4).
async fn verify_binding(
    state: &AppState,
    tenant: Uuid,
    binding: &Jws,
    jwk: &Value,
) -> AcmeResult<Uuid> {
    let unauthorized = || Problem::unauthorized("invalid external account binding");
    let protected: Value =
        serde_json::from_slice(&b64(&binding.protected)?).map_err(|_| unauthorized())?;
    let expected_url = format!("{}/new-account", base(state, tenant)?);
    if protected["alg"] != "HS256"
        || protected["url"].as_str() != Some(expected_url.as_str())
        || protected.get("nonce").is_some()
    {
        return Err(unauthorized());
    }
    let id = protected["kid"]
        .as_str()
        .and_then(|k| Uuid::parse_str(k).ok())
        .ok_or_else(unauthorized)?;
    let key = state
        .acme_server
        .eab_key(id)
        .await?
        .filter(|k| k.tenant_id == tenant && k.valid_at(clock::now()))
        .ok_or_else(unauthorized)?;
    let vault = state.vault.as_ref().ok_or_else(Problem::internal)?;
    let secret = vault
        .open(&format!("acme-eab:{id}"), &key.sealed_key)
        .map_err(|_| Problem::internal())?;
    let message = format!("{}.{}", binding.protected, binding.payload);
    ring::hmac::verify(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret),
        message.as_bytes(),
        &b64(&binding.signature)?,
    )
    .map_err(|_| unauthorized())?;
    let bound: Value =
        serde_json::from_slice(&b64(&binding.payload)?).map_err(|_| unauthorized())?;
    if thumbprint(&bound)?.1 != *jwk {
        return Err(unauthorized());
    }
    Ok(id)
}

async fn account(
    State(state): State<AppStateRef>,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&state, tenant, &format!("/account/{id}"), &headers, &body).await?;
        let account = request.account()?;
        if account.id != id {
            return Err(Problem::unauthorized("not your account"));
        }
        let (url, body) = account_body(&state, account)?;
        Ok(json_response(StatusCode::OK, Some(&url), &body))
    }
    .await;
    respond(&state, tenant, result)
}

#[derive(Deserialize)]
struct NewOrder {
    identifiers: Vec<Identifier>,
}

/// The binding key an account was created with, while it is valid (a rotated environment key
/// stops at the end of its grace).
async fn account_key(state: &AppState, account: &ServerAccount) -> AcmeResult<EabKey> {
    state
        .acme_server
        .eab_key(account.eab_id)
        .await?
        .filter(|k| k.tenant_id == account.tenant_id && k.valid_at(clock::now()))
        .ok_or_else(|| {
            Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "the account's binding key was rotated or revoked",
            )
        })
}

/// What an account may order: with an environment's key (ADR-0162 §3) only the explicit
/// `.internal` names of that environment's components, never another environment's; with a
/// tenant key the tenant's targets (ADR-0014).
async fn allowed_for(state: &AppState, tenant: Uuid, key: &EabKey) -> AcmeResult<Vec<String>> {
    match &key.environment {
        Some((application, environment)) => {
            environment_names(state, tenant, *application, environment).await
        }
        None => allowed_identifiers(state, tenant).await,
    }
}

/// `<component>.<environment>.<application>.internal` of the containers with a port in the
/// environment's newest deployments (the live one and one still rolling out).
async fn environment_names(
    state: &AppState,
    tenant: Uuid,
    application: Uuid,
    environment: &str,
) -> AcmeResult<Vec<String>> {
    let Some(app) = state.applications.application(tenant, application).await? else {
        return Ok(Vec::new());
    };
    let (deployments, _) = state
        .hosting
        .app_deployments(application, 0, ENVIRONMENT_DEPLOYMENTS)
        .await?;
    let mut names: Vec<String> = deployments
        .iter()
        .filter(|d| d.environment == environment)
        .take(2)
        .flat_map(|d| d.services.iter())
        .filter(|w| w.isolate.is_none() && w.port.is_some() && !w.postgres_backup)
        .map(|w| {
            format!(
                "{}.{environment}.{}.{}",
                w.component,
                app.name,
                crate::internal_dns::TENANT_ZONE
            )
        })
        .filter(|name| crate::internal_dns::valid_name(name))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// Deployments looked at for an environment's names (newest first, of every environment).
const ENVIRONMENT_DEPLOYMENTS: i64 = 50;

/// The CA an account's certificates come from: an environment's key issues from the workload
/// CA, like the components' identities (ADR-0162 §3); a tenant key from the tenant CA.
async fn issuing_ca(
    state: &AppState,
    key: &EabKey,
) -> AcmeResult<(&'static str, opngw_pki::Authority)> {
    let unavailable = || {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "serverInternal",
            "the issuing CA is not available",
        )
    };
    if key.environment.is_some() {
        let ca = crate::ca::intermediate(
            state.pki.as_ref(),
            state.vault.as_deref(),
            crate::ca::WORKLOAD_CA,
            "opngw workload CA",
            "component identities",
        )
        .await
        .map_err(|_| unavailable())?;
        Ok((crate::ca::WORKLOAD_CA, ca))
    } else {
        let ca = authority(state, TENANT_CA)
            .await
            .map_err(|_| unavailable())?;
        Ok((TENANT_CA, ca))
    }
}

/// How often rotated keys past their grace are removed (orders check the grace themselves).
const RETIREMENT_SWEEP: Duration = Duration::from_mins(10);

/// Removes rotated environment keys whose grace ended, and their accounts, until `stop` changes.
pub async fn run_retirement(
    state: std::sync::Arc<AppState>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        match state.acme_server.purge_retired_eab_keys(clock::now()).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(keys = n, "rotated ACME keys removed"),
            Err(error) => tracing::warn!(%error, "cannot remove rotated ACME keys"),
        }
        tokio::select! {
            () = tokio::time::sleep(RETIREMENT_SWEEP) => {}
            _ = stop.changed() => return,
        }
    }
}

/// Names and addresses of the tenant's targets.
async fn allowed_identifiers(state: &AppState, tenant: Uuid) -> AcmeResult<Vec<String>> {
    let pools = state.config.pools(tenant).await?;
    Ok(pools
        .iter()
        .flat_map(|p| p.targets.iter())
        .filter_map(|t| {
            t.rsplit_once(':').map(|(host, _)| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase()
            })
        })
        .collect())
}

fn normalize(identifier: &Identifier) -> AcmeResult<Identifier> {
    let rejected = |detail: &str| {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "rejectedIdentifier",
            detail.to_owned(),
        )
    };
    let value = match identifier.kind.as_str() {
        "dns" => opngw_core::config::normalize_host(&identifier.value)
            .filter(|h| !h.starts_with("*."))
            .ok_or_else(|| rejected("invalid or wildcard DNS name"))?,
        "ip" => identifier
            .value
            .parse::<IpAddr>()
            .map_err(|_| rejected("invalid IP address"))?
            .to_string(),
        _ => {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "unsupportedIdentifier",
                "only dns and ip",
            ));
        }
    };
    Ok(Identifier {
        kind: identifier.kind.clone(),
        value,
    })
}

fn order_body(base: &str, order: &ServerOrder) -> Value {
    let mut body = json!({
        "status": order.status,
        "expires": clock::format(order.expires_at),
        "identifiers": order.identifiers,
        "authorizations": (0..order.identifiers.len()).map(|i| format!("{base}/authz/{}/{i}", order.id)).collect::<Vec<_>>(),
        "finalize": format!("{base}/finalize/{}", order.id),
    });
    if order.status == "valid" {
        body["certificate"] = Value::from(format!("{base}/certificate/{}", order.id));
    }
    body
}

async fn new_order(
    State(state): State<AppStateRef>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&state, tenant, "/new-order", &headers, &body).await?;
        let account = request.account()?;
        let input: NewOrder = request.json()?;
        if input.identifiers.is_empty() || input.identifiers.len() > MAX_IDENTIFIERS {
            return Err(Problem::malformed(
                "between 1 and 20 identifiers are required",
            ));
        }
        let key = account_key(&state, account).await?;
        let allowed = allowed_for(&state, tenant, &key).await?;
        let mut identifiers: Vec<Identifier> = Vec::new();
        for identifier in &input.identifiers {
            let identifier = normalize(identifier)?;
            if !allowed.contains(&identifier.value) {
                let why = if key.environment.is_some() {
                    "is not a component name of this key's environment (<component>.<environment>.<application>.internal)"
                } else {
                    "is not a target of this tenant"
                };
                return Err(Problem::new(
                    StatusCode::FORBIDDEN,
                    "rejectedIdentifier",
                    format!("{} {why}", identifier.value),
                ));
            }
            if !identifiers.contains(&identifier) {
                identifiers.push(identifier);
            }
        }
        let order = ServerOrder {
            id: Uuid::now_v7(),
            account_id: account.id,
            identifiers,
            // Authorized by policy (binding key + target list), so the order is ready at once.
            status: "ready".into(),
            expires_at: clock::now() + ORDER_LIFETIME,
            certificate_pem: None,
            created_at: clock::now(),
        };
        state.acme_server.create_server_order(&order).await?;
        let base = base(&state, tenant)?;
        Ok(json_response(
            StatusCode::CREATED,
            Some(&format!("{base}/order/{}", order.id)),
            &order_body(&base, &order),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

/// Loads an order of the signing account.
async fn own_order(state: &AppState, request: &Verified, id: Uuid) -> AcmeResult<ServerOrder> {
    let account = request.account()?;
    state
        .acme_server
        .server_order(id)
        .await?
        .filter(|o| o.account_id == account.id)
        .ok_or_else(Problem::not_found)
}

async fn order(
    State(state): State<AppStateRef>,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&state, tenant, &format!("/order/{id}"), &headers, &body).await?;
        let order = own_order(&state, &request, id).await?;
        Ok(json_response(
            StatusCode::OK,
            None,
            &order_body(&base(&state, tenant)?, &order),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

fn challenge_body(base: &str, order: &ServerOrder, index: usize) -> Value {
    json!({
        "type": "http-01",
        "url": format!("{base}/challenge/{}/{index}", order.id),
        "token": URL_SAFE_NO_PAD.encode(format!("{}-{index}", order.id)),
        "status": "valid",
        "validated": clock::format(order.created_at),
    })
}

async fn authz(
    State(state): State<AppStateRef>,
    Path((tenant, id, index)): Path<(Uuid, Uuid, usize)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(
            &state,
            tenant,
            &format!("/authz/{id}/{index}"),
            &headers,
            &body,
        )
        .await?;
        let order = own_order(&state, &request, id).await?;
        let identifier = order
            .identifiers
            .get(index)
            .ok_or_else(Problem::not_found)?;
        let base = base(&state, tenant)?;
        Ok(json_response(
            StatusCode::OK,
            None,
            &json!({
                "status": "valid",
                "expires": clock::format(order.expires_at),
                "identifier": identifier,
                "challenges": [challenge_body(&base, &order, index)],
            }),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

async fn challenge(
    State(state): State<AppStateRef>,
    Path((tenant, id, index)): Path<(Uuid, Uuid, usize)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(
            &state,
            tenant,
            &format!("/challenge/{id}/{index}"),
            &headers,
            &body,
        )
        .await?;
        let order = own_order(&state, &request, id).await?;
        if index >= order.identifiers.len() {
            return Err(Problem::not_found());
        }
        Ok(json_response(
            StatusCode::OK,
            None,
            &challenge_body(&base(&state, tenant)?, &order, index),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

#[derive(Deserialize)]
struct Finalize {
    csr: String,
}

async fn finalize(
    State(state): State<AppStateRef>,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&state, tenant, &format!("/finalize/{id}"), &headers, &body).await?;
        let order = own_order(&state, &request, id).await?;
        if order.status != "ready" || order.expires_at < clock::now() {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "orderNotReady",
                "order is not ready",
            ));
        }
        let input: Finalize = request.json()?;
        let csr_der = b64(&input.csr)?;
        let csr_pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            base64::engine::general_purpose::STANDARD.encode(&csr_der)
        );
        let names: Vec<String> = order.identifiers.iter().map(|i| i.value.clone()).collect();
        let key = account_key(&state, request.account()?).await?;
        let (ca_id, ca) = issuing_ca(&state, &key).await?;
        // Names always come from the order; only the public key is taken from the CSR.
        let leaf = LeafRequest {
            profile: Profile::Server,
            common_name: names[0].clone(),
            subject_alt_names: names.clone(),
            validity_days: VALIDITY_DAYS,
            key: KeySource::Csr(csr_pem),
        };
        let issued = ca
            .issue(&leaf, &revocation(&state, ca_id))
            .map_err(|e| Problem::new(StatusCode::BAD_REQUEST, "badCSR", e.to_string()))?;
        let chain_pem = export::bundle(&issued.cert, &issued.chain);
        let stored = StoredCert {
            serial: issued.serial.clone(),
            ca_id: ca_id.into(),
            tenant_id: Some(tenant),
            profile: "server".into(),
            common_name: names[0].clone(),
            names: names.clone(),
            cert_der: issued.cert.to_vec(),
            not_after: issued.not_after,
            created_at: clock::now(),
            created_by: None,
            revoked_at: None,
        };
        let entry = AuditEntry::new(
            None,
            "certificate.issue",
            format!("certificate:{}", issued.serial),
        )
        .tenant(tenant)
        .after(json!({
            "profile": "server",
            "names": names,
            "acme_order": id,
            "acme_key": key.id,
            "application": key.environment.as_ref().map(|(a, _)| a),
            "environment": key.environment.as_ref().map(|(_, e)| e),
        }));
        state.pki.add_certificate(&stored, Some(entry)).await?;
        if !state
            .acme_server
            .complete_server_order(id, &chain_pem)
            .await?
        {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "orderNotReady",
                "order is not ready",
            ));
        }
        let order = ServerOrder {
            status: "valid".into(),
            certificate_pem: Some(chain_pem),
            ..order
        };
        let base = base(&state, tenant)?;
        Ok(json_response(
            StatusCode::OK,
            Some(&format!("{base}/order/{id}")),
            &order_body(&base, &order),
        ))
    }
    .await;
    respond(&state, tenant, result)
}

async fn certificate(
    State(state): State<AppStateRef>,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(
            &state,
            tenant,
            &format!("/certificate/{id}"),
            &headers,
            &body,
        )
        .await?;
        let order = own_order(&state, &request, id).await?;
        let pem = order.certificate_pem.ok_or_else(Problem::not_found)?;
        let mut response = pem.into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/pem-certificate-chain"),
        );
        Ok(response)
    }
    .await;
    respond(&state, tenant, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_matches_rfc_7638_example() {
        // RFC 7638 §3.1.
        let jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(
            thumbprint(&jwk).unwrap().0,
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn rs256_signatures_verify() {
        // Generated with `openssl dgst -sha256 -sign` (2048-bit key, discarded afterwards).
        let jwk = json!({
            "kty": "RSA",
            "e": "AQAB",
            "n": "x7o-HkAnMimh0nWvm6qE5I8YSm-AIHAKio0xFcITSGUQE7A7uBW8CscRFsEcB0yahMWMQRbHiXSpRITAGykWyEgUqUNY08UJibbbAmiZW2GbDYBZnno2unX9tRsAquxIgbLE-etxuDmYnyFCor2oepPJlRvymR6UlECQHdWSfPBcIgRobrT5ucfSV5R0b0ZOFj7PoA1FkYIVr0iLA9l4yZvrRcSEk1qvJQyajYfrNwbgiLGYYCDxmrBftLUxqC-NIeLK_rhIfS51jP9-X22gx7yID-s_jsHV32443I-m2GbI_KZsvZ4NsGR26i_cm7k5JWCtlt_gxudM-zpAPlVaoQ",
        });
        let signature = b64("UBiAqV_jBamuRt7A_dEGxt97MdZX59dl0h2aa7ja1w4SdytRQbX85fLdLRgJxILMFj8icAtWekrrC3RsWQG5lqcUndtHVa-MZ9iGZs7iTSyFxPUViJjJQL1Zd-2j3KeDpyBHzEruUWUvCirsv3rSWfOXRWDikfJisgZBI0blBkDxX7lmanyEt-Kk7lXjDzi1QHb4HqVZGz8vNaabighGupngI0daDhIBiXPHGd3AcJIp-BLIBwmNaKaCf78_aE_C6HVz3xeebOH8K3wsrxPBNrXILZhcNYZJag-CrxlibdGuyTBIiVVtw3edVcxi3djc7DjKsWrLFpBJ4JB8XhjQfQ").unwrap();
        let message = b"eyJhbGciOiJSUzI1NiJ9.e30";
        assert!(verify_signature("RS256", &jwk, message, &signature).is_ok());
        assert!(verify_signature("RS256", &jwk, b"tampered", &signature).is_err());
        assert!(verify_signature("ES256", &jwk, message, &signature).is_err());
    }

    #[test]
    fn identifiers_are_normalized_and_wildcards_rejected() {
        let id = |kind: &str, value: &str| Identifier {
            kind: kind.into(),
            value: value.into(),
        };
        assert_eq!(
            normalize(&id("dns", "Orders.Internal")).unwrap().value,
            "orders.internal"
        );
        assert_eq!(normalize(&id("ip", "10.0.0.7")).unwrap().value, "10.0.0.7");
        assert!(normalize(&id("dns", "*.internal")).is_err());
        assert!(normalize(&id("ip", "not-an-ip")).is_err());
        assert!(normalize(&id("email", "a@b")).is_err());
    }

    #[test]
    fn nonces_are_single_use() {
        let nonce = issue_nonce();
        assert!(consume_nonce(&nonce));
        assert!(!consume_nonce(&nonce));
        assert!(!consume_nonce("forged"));
    }
}
