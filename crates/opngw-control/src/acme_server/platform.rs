//! Platform ACME directory (RFC 8555, ADR-0114): certificates for the installation's public
//! listener names from its own PKI, for installations without a public CA (private networks,
//! air-gapped customers, the lab).
//!
//! Unlike the tenant directories (ADR-0014), identifiers are proven like at a public CA: HTTP-01
//! (a GET on port 80 of the name's addresses) or DNS-01 (a TXT record at `_acme-challenge`),
//! resolved through the configured resolver; wildcards only through DNS-01. Only names at or below
//! the operator's `acme_directory.domains` can be ordered. Certificates come from the *listener*
//! intermediate under the installation's root, so clients trust one root. The control plane's own
//! ACME client uses this directory exactly like Let's Encrypt: only `[acme] directory` and
//! `ca_bundle` differ.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hickory_resolver::TokioResolver;
use http_body_util::BodyExt;
use opngw_pki::{Authority, KeyAlgorithm, KeySource, LeafRequest, Profile, export};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::{
    AcmeResult, Problem, b64, check_jws, issue_nonce, json_response, parse_jws, thumbprint,
};
use crate::api::{AppState, ROOT_CA, revocation};
use crate::audit::AuditEntry;
use crate::clock;
use crate::config::AcmeDirectoryConfig;
use crate::store::{
    Identifier, PlatformAccount, PlatformAuthorization, PlatformOrder, StoredCa, StoredCert,
};

/// Intermediate under the installation's root that issues public listener certificates.
pub const LISTENER_CA: &str = "listener";
/// Path of the directory below the listener's origin.
const PREFIX: &str = "/acme/platform";
/// Lifetime of orders and their authorizations.
const ORDER_LIFETIME: time::Duration = time::Duration::hours(1);
const MAX_IDENTIFIERS: usize = 20;
/// Validation attempts and the pause between them (DNS propagation, gateways applying the
/// snapshot with the challenge).
const ATTEMPTS: u32 = 3;
const ATTEMPT_PAUSE: Duration = Duration::from_secs(2);
const HTTP01_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes of an HTTP-01 response that are read.
const HTTP01_MAX_BODY: usize = 8 * 1024;

/// The directory: configuration, resolver and the control plane's state.
#[derive(Debug)]
pub struct Directory {
    state: Arc<AppState>,
    config: AcmeDirectoryConfig,
    domains: Vec<String>,
    /// Port the listener is reachable on (default URLs).
    port: u16,
    resolver: TokioResolver,
}

type DirectoryRef = Arc<Directory>;

impl Directory {
    /// Creates the directory; `port` is the listener's port for URLs of unknown hosts.
    ///
    /// # Errors
    ///
    /// Returns an error if the resolver cannot be set up.
    pub fn new(
        state: Arc<AppState>,
        config: AcmeDirectoryConfig,
        port: u16,
    ) -> Result<Arc<Self>, String> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        let mut builder = match config.resolver {
            Some(address) => {
                let mut server = NameServerConfig::udp_and_tcp(address.ip());
                for connection in &mut server.connections {
                    connection.port = address.port();
                }
                TokioResolver::builder_with_config(
                    ResolverConfig::from_name_servers(vec![server]),
                    hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
                )
            }
            None => TokioResolver::builder_tokio().map_err(|e| e.to_string())?,
        };
        // Validation must see the current records, not a cached answer from a failed attempt.
        builder.options_mut().cache_size = 0;
        builder.options_mut().timeout = Duration::from_secs(5);
        let resolver = builder.build().map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            state,
            domains: config.normalized_domains(),
            config,
            port,
            resolver,
        }))
    }
}

/// Whether `name` (without a wildcard prefix) is at or below an allowed domain.
fn allowed(domains: &[String], name: &str) -> bool {
    domains.iter().any(|d| {
        name == d
            || name
                .strip_suffix(d.as_str())
                .is_some_and(|p| p.ends_with('.'))
    })
}

/// Serves the directory on `listener` (TLS with a certificate for `config.names` from the
/// infrastructure CA, renewed like the sync API's) until `stop` is set.
///
/// # Errors
///
/// Returns an error if the CAs are not set up or the resolver cannot be created.
pub async fn serve(
    state: Arc<AppState>,
    config: AcmeDirectoryConfig,
    listener: TcpListener,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    if let Err(problem) = listener_ca(&state).await {
        // Not fatal: the CA is created on the first finalize once the root key is online.
        tracing::warn!(error = %problem.detail, "platform ACME directory: no listener CA yet");
    }
    let identity = crate::config::SyncServerConfig {
        address: SocketAddr::from(([0, 0, 0, 0], port)),
        tls: None,
        names: config.names.clone(),
        ca_out: None,
    };
    let cert =
        crate::bootstrap::SyncCert::with_purpose(&state, &identity, "ACME directory").await?;
    let renew = tokio::spawn(Arc::clone(&cert).renew(Arc::clone(&state), identity, stop.clone()));
    let directory = Directory::new(Arc::clone(&state), config, port)?;
    tracing::info!(port, "platform ACME directory listening");
    Ok(tokio::spawn(async move {
        crate::server::serve_http(
            listener,
            Some(crate::server::auto_acceptor(cert)),
            router(directory),
            stop,
        )
        .await;
        renew.abort();
    }))
}

/// Routes of the directory (JWS-authenticated, no sessions).
pub fn router(directory: DirectoryRef) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/directory"), get(directory_index))
        .route(
            &format!("{PREFIX}/new-nonce"),
            get(new_nonce).head(new_nonce),
        )
        .route(&format!("{PREFIX}/new-account"), post(new_account))
        .route(&format!("{PREFIX}/account/{{id}}"), post(account))
        .route(&format!("{PREFIX}/account/{{id}}/orders"), post(orders))
        .route(&format!("{PREFIX}/new-order"), post(new_order))
        .route(&format!("{PREFIX}/order/{{id}}"), post(order))
        .route(&format!("{PREFIX}/authz/{{id}}"), post(authz))
        .route(
            &format!("{PREFIX}/challenge/{{id}}/{{kind}}"),
            post(challenge),
        )
        .route(&format!("{PREFIX}/finalize/{{id}}"), post(finalize))
        .route(&format!("{PREFIX}/certificate/{{id}}"), post(certificate))
        .route(&format!("{PREFIX}/revoke-cert"), post(revoke_cert))
        .with_state(directory)
}

// ----------------------------------------------------------------------------- base URL

/// `https://{host}/acme/platform` for the host the client connected to, if it is one of the
/// listener's names; otherwise the first name.
struct Base(String);

impl FromRequestParts<DirectoryRef> for Base {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        directory: &DirectoryRef,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let authority = parts.uri.authority().map(ToString::to_string).or_else(|| {
            parts
                .headers
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_owned)
        });
        std::future::ready(Ok(Self(base_url(
            &directory.config.names,
            directory.port,
            authority.as_deref(),
        ))))
    }
}

fn base_url(names: &[String], port: u16, authority: Option<&str>) -> String {
    let known = authority
        .and_then(|a| a.parse::<axum::http::uri::Authority>().ok())
        .filter(|a| {
            names.iter().any(|n| {
                n.trim_matches(['[', ']'])
                    .eq_ignore_ascii_case(a.host().trim_matches(['[', ']']))
            })
        });
    if let Some(authority) = known {
        return format!(
            "https://{}{PREFIX}",
            authority.as_str().to_ascii_lowercase()
        );
    }
    let host = names.first().map_or("localhost", String::as_str);
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        format!("https://{host}{PREFIX}")
    } else {
        format!("https://{host}:{port}{PREFIX}")
    }
}

// ----------------------------------------------------------------------------- responses

fn respond(base: &str, result: AcmeResult<Response>) -> Response {
    let mut response = result.unwrap_or_else(|p| {
        let body = json!({
            "type": format!("urn:ietf:params:acme:error:{}", p.kind),
            "detail": p.detail,
            "status": p.status.as_u16(),
        });
        let mut response = (p.status, body.to_string()).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if p.kind == "rateLimited" {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("3600"));
        }
        response
    });
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(nonce) = HeaderValue::from_str(&issue_nonce()) {
        headers.insert("replay-nonce", nonce);
    }
    if let Ok(link) = HeaderValue::from_str(&format!("<{base}/directory>;rel=\"index\"")) {
        headers.insert(header::LINK, link);
    }
    response
}

fn problem_json(kind: &str, detail: &str) -> String {
    json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail }).to_string()
}

fn rate_limited(detail: &str) -> Problem {
    Problem::new(StatusCode::TOO_MANY_REQUESTS, "rateLimited", detail)
}

fn unknown_account() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "accountDoesNotExist",
        "unknown account",
    )
}

// ----------------------------------------------------------------------------- JWS

/// A verified request: payload (empty for POST-as-GET) and the signer.
struct Request {
    payload: Vec<u8>,
    account: Option<PlatformAccount>,
    jwk: Value,
}

impl Request {
    fn account(&self) -> AcmeResult<&PlatformAccount> {
        self.account
            .as_ref()
            .ok_or_else(|| Problem::malformed("requests must be signed with the account URL (kid)"))
    }

    fn json<T: for<'de> Deserialize<'de>>(&self) -> AcmeResult<T> {
        serde_json::from_slice(&self.payload).map_err(|e| Problem::malformed(e.to_string()))
    }
}

async fn verify(
    directory: &Directory,
    base: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> AcmeResult<Request> {
    let (jws, protected, alg) = parse_jws(&format!("{base}{path}"), headers, body)?;
    let (account, jwk) = match (protected.get("jwk"), protected["kid"].as_str()) {
        (Some(jwk), None) => (None, thumbprint(jwk)?.1),
        (None, Some(kid)) => {
            // The account URL may name another of the listener's hosts; the signature decides.
            let id = kid
                .rsplit_once(&format!("{PREFIX}/account/"))
                .and_then(|(_, id)| Uuid::parse_str(id).ok())
                .ok_or_else(unknown_account)?;
            let account = directory
                .state
                .acme_server
                .platform_account(id)
                .await?
                .filter(|a| a.status == "valid")
                .ok_or_else(unknown_account)?;
            let jwk: Value = serde_json::from_str(&account.jwk).map_err(|_| Problem::internal())?;
            (Some(account), jwk)
        }
        _ => return Err(Problem::malformed("exactly one of jwk and kid is required")),
    };
    let payload = check_jws(&jws, &protected, &alg, &jwk)?;
    Ok(Request {
        payload,
        account,
        jwk,
    })
}

// ----------------------------------------------------------------------------- directory

async fn directory_index(State(_directory): State<DirectoryRef>, Base(base): Base) -> Response {
    let body = json!({
        "newNonce": format!("{base}/new-nonce"),
        "newAccount": format!("{base}/new-account"),
        "newOrder": format!("{base}/new-order"),
        "revokeCert": format!("{base}/revoke-cert"),
        "meta": { "externalAccountRequired": false },
    });
    respond(&base, Ok(json_response(StatusCode::OK, None, &body)))
}

async fn new_nonce(Base(base): Base, method: axum::http::Method) -> Response {
    let status = if method == axum::http::Method::HEAD {
        StatusCode::OK
    } else {
        StatusCode::NO_CONTENT
    };
    respond(&base, Ok(status.into_response()))
}

// ----------------------------------------------------------------------------- accounts

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NewAccount {
    #[serde(default)]
    contact: Vec<String>,
    #[serde(default)]
    only_return_existing: bool,
}

fn account_response(base: &str, account: &PlatformAccount, status: StatusCode) -> Response {
    let url = format!("{base}/account/{}", account.id);
    json_response(
        status,
        Some(&url),
        &json!({
            "status": account.status,
            "contact": account.contact,
            "orders": format!("{url}/orders"),
        }),
    )
}

async fn new_account(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&directory, &base, "/new-account", &headers, &body).await?;
        if request.account.is_some() {
            return Err(Problem::malformed("newAccount must be signed with jwk"));
        }
        let input: NewAccount = request.json()?;
        let (thumbprint, jwk) = thumbprint(&request.jwk)?;
        let store = &directory.state.acme_server;
        if let Some(existing) = store.platform_account_by_thumbprint(&thumbprint).await? {
            return Ok(account_response(&base, &existing, StatusCode::OK));
        }
        if input.only_return_existing {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "accountDoesNotExist",
                "no account for this key",
            ));
        }
        if input.contact.len() > 4
            || input
                .contact
                .iter()
                .any(|c| !c.starts_with("mailto:") || c.len() > 254)
        {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "invalidContact",
                "up to 4 mailto: contacts",
            ));
        }
        let hour_ago = clock::now() - time::Duration::hours(1);
        if store.platform_accounts_since(hour_ago).await?
            >= i64::from(directory.config.accounts_per_hour)
        {
            return Err(rate_limited("too many new accounts in the last hour"));
        }
        let account = PlatformAccount {
            id: Uuid::now_v7(),
            thumbprint,
            jwk: jwk.to_string(),
            contact: input.contact,
            status: "valid".into(),
            created_at: clock::now(),
        };
        let entry = AuditEntry::new(
            None,
            "platform_acme_account.create",
            format!("platform_acme_account:{}", account.id),
        )
        .after(json!({ "contact": account.contact }));
        store.create_platform_account(&account, entry).await?;
        Ok(account_response(&base, &account, StatusCode::CREATED))
    }
    .await;
    respond(&base, result)
}

async fn account(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(
            &directory,
            &base,
            &format!("/account/{id}"),
            &headers,
            &body,
        )
        .await?;
        let account = request.account()?;
        if account.id != id {
            return Err(Problem::unauthorized("not your account"));
        }
        // Updates (contact, deactivation) are not supported; the account is returned as is.
        Ok(account_response(&base, account, StatusCode::OK))
    }
    .await;
    respond(&base, result)
}

async fn orders(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let path = format!("/account/{id}/orders");
        let request = verify(&directory, &base, &path, &headers, &body).await?;
        if request.account()?.id != id {
            return Err(Problem::unauthorized("not your account"));
        }
        let ids = directory.state.acme_server.platform_order_ids(id).await?;
        let urls: Vec<String> = ids.iter().map(|o| format!("{base}/order/{o}")).collect();
        Ok(json_response(
            StatusCode::OK,
            None,
            &json!({ "orders": urls }),
        ))
    }
    .await;
    respond(&base, result)
}

// ----------------------------------------------------------------------------- orders

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewOrder {
    identifiers: Vec<Identifier>,
    not_before: Option<String>,
    not_after: Option<String>,
}

/// Validates an ordered identifier: a DNS name (optionally `*.` + name) below an allowed domain.
/// Returns the normalized value and the name to authorize.
fn order_identifier(domains: &[String], identifier: &Identifier) -> AcmeResult<(String, String)> {
    if identifier.kind != "dns" {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "unsupportedIdentifier",
            "only dns identifiers",
        ));
    }
    let rejected =
        |detail: String| Problem::new(StatusCode::BAD_REQUEST, "rejectedIdentifier", detail);
    let value = opngw_core::config::normalize_host(identifier.value.trim_end_matches('.'))
        .filter(|v| v.parse::<IpAddr>().is_err())
        .ok_or_else(|| rejected(format!("invalid DNS name {:?}", identifier.value)))?;
    let name = value.strip_prefix("*.").unwrap_or(&value).to_owned();
    if !allowed(domains, &name) {
        return Err(rejected(format!(
            "{value} is outside the domains of this directory"
        )));
    }
    Ok((value, name))
}

fn order_status(order: &PlatformOrder) -> &str {
    let open = matches!(order.status.as_str(), "pending" | "ready");
    if open && order.expires_at < clock::now() {
        "invalid"
    } else {
        &order.status
    }
}

fn order_body(
    base: &str,
    order: &PlatformOrder,
    authorizations: &[PlatformAuthorization],
) -> Value {
    let mut body = json!({
        "status": order_status(order),
        "expires": clock::format(order.expires_at),
        "identifiers": order.identifiers,
        "authorizations": authorizations.iter().map(|a| format!("{base}/authz/{}", a.id)).collect::<Vec<_>>(),
        "finalize": format!("{base}/finalize/{}", order.id),
    });
    if order.status == "valid" {
        body["certificate"] = Value::from(format!("{base}/certificate/{}", order.id));
    }
    if let Some(error) = order
        .error
        .as_deref()
        .and_then(|e| serde_json::from_str::<Value>(e).ok())
    {
        body["error"] = error;
    }
    body
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    let _ = SystemRandom::new().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn new_order(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&directory, &base, "/new-order", &headers, &body).await?;
        let account = request.account()?;
        let input: NewOrder = request.json()?;
        if input.not_before.is_some() || input.not_after.is_some() {
            return Err(Problem::malformed(
                "notBefore and notAfter are not supported",
            ));
        }
        if input.identifiers.is_empty() || input.identifiers.len() > MAX_IDENTIFIERS {
            return Err(Problem::malformed(
                "between 1 and 20 identifiers are required",
            ));
        }
        let mut identifiers: Vec<Identifier> = Vec::new();
        let mut names: Vec<(String, bool)> = Vec::new();
        for identifier in &input.identifiers {
            let (value, name) = order_identifier(&directory.domains, identifier)?;
            let normalized = Identifier {
                kind: "dns".into(),
                value: value.clone(),
            };
            if !identifiers.contains(&normalized) {
                identifiers.push(normalized);
                names.push((name, value.starts_with("*.")));
            }
        }
        let store = &directory.state.acme_server;
        let hour_ago = clock::now() - time::Duration::hours(1);
        if store.platform_orders_since(account.id, hour_ago).await?
            >= i64::from(directory.config.orders_per_hour)
        {
            return Err(rate_limited(
                "too many new orders of this account in the last hour",
            ));
        }
        let now = clock::now();
        let order = PlatformOrder {
            id: Uuid::now_v7(),
            account_id: account.id,
            identifiers,
            status: "pending".into(),
            expires_at: now + ORDER_LIFETIME,
            error: None,
            certificate_serial: None,
            certificate_pem: None,
            created_at: now,
        };
        let authorizations: Vec<PlatformAuthorization> = names
            .into_iter()
            .enumerate()
            .map(|(position, (name, wildcard))| PlatformAuthorization {
                id: Uuid::now_v7(),
                order_id: order.id,
                position: i64::try_from(position).unwrap_or_default(),
                name,
                wildcard,
                token: random_token(),
                status: "pending".into(),
                challenge: None,
                processing: false,
                error: None,
                validated_at: None,
                expires_at: order.expires_at,
            })
            .collect();
        store.create_platform_order(&order, &authorizations).await?;
        Ok(json_response(
            StatusCode::CREATED,
            Some(&format!("{base}/order/{}", order.id)),
            &order_body(&base, &order, &authorizations),
        ))
    }
    .await;
    respond(&base, result)
}

/// Loads an order of the signing account.
async fn own_order(
    directory: &Directory,
    request: &Request,
    id: Uuid,
) -> AcmeResult<PlatformOrder> {
    let account = request.account()?;
    directory
        .state
        .acme_server
        .platform_order(id)
        .await?
        .filter(|o| o.account_id == account.id)
        .ok_or_else(Problem::not_found)
}

async fn order(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&directory, &base, &format!("/order/{id}"), &headers, &body).await?;
        let order = own_order(&directory, &request, id).await?;
        let authorizations = directory
            .state
            .acme_server
            .platform_authorizations(id)
            .await?;
        Ok(json_response(
            StatusCode::OK,
            None,
            &order_body(&base, &order, &authorizations),
        ))
    }
    .await;
    respond(&base, result)
}

// ----------------------------------------------------------------------------- authorizations

/// Challenge types offered for an authorization: wildcards only through DNS-01.
fn offered(authorization: &PlatformAuthorization) -> &'static [&'static str] {
    if authorization.wildcard {
        &["dns-01"]
    } else {
        &["http-01", "dns-01"]
    }
}

fn authz_status(authorization: &PlatformAuthorization) -> &str {
    if authorization.status == "pending" && authorization.expires_at < clock::now() {
        "expired"
    } else {
        &authorization.status
    }
}

fn challenge_body(base: &str, authorization: &PlatformAuthorization, kind: &str) -> Value {
    let answered = authorization.challenge.as_deref() == Some(kind);
    let status = match (
        answered,
        authorization.processing,
        authorization.status.as_str(),
    ) {
        (true, true, _) => "processing",
        (true, false, "valid") => "valid",
        (true, false, "invalid") => "invalid",
        _ => "pending",
    };
    let mut body = json!({
        "type": kind,
        "url": format!("{base}/challenge/{}/{kind}", authorization.id),
        "token": authorization.token,
        "status": status,
    });
    if answered {
        if let Some(at) = authorization.validated_at {
            body["validated"] = Value::from(clock::format(at));
        }
        if let Some(error) = authorization
            .error
            .as_deref()
            .and_then(|e| serde_json::from_str::<Value>(e).ok())
        {
            body["error"] = error;
        }
    }
    body
}

fn authz_body(base: &str, authorization: &PlatformAuthorization) -> Value {
    let mut body = json!({
        "status": authz_status(authorization),
        "expires": clock::format(authorization.expires_at),
        "identifier": { "type": "dns", "value": authorization.name },
        "challenges": offered(authorization)
            .iter()
            .map(|kind| challenge_body(base, authorization, kind))
            .collect::<Vec<_>>(),
    });
    if authorization.wildcard {
        body["wildcard"] = Value::Bool(true);
    }
    body
}

/// Loads an authorization of an order of the signing account.
async fn own_authorization(
    directory: &Directory,
    request: &Request,
    id: Uuid,
) -> AcmeResult<PlatformAuthorization> {
    let authorization = directory
        .state
        .acme_server
        .platform_authorization(id)
        .await?
        .ok_or_else(Problem::not_found)?;
    own_order(directory, request, authorization.order_id).await?;
    Ok(authorization)
}

async fn authz(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&directory, &base, &format!("/authz/{id}"), &headers, &body).await?;
        let authorization = own_authorization(&directory, &request, id).await?;
        // Deactivation by the client (RFC 8555 §7.5.2) is not supported.
        Ok(json_response(
            StatusCode::OK,
            None,
            &authz_body(&base, &authorization),
        ))
    }
    .await;
    respond(&base, result)
}

async fn challenge(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path((id, kind)): Path<(Uuid, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let path = format!("/challenge/{id}/{kind}");
        let request = verify(&directory, &base, &path, &headers, &body).await?;
        let mut authorization = own_authorization(&directory, &request, id).await?;
        let Some(kind) = offered(&authorization).iter().find(|k| **k == kind) else {
            return Err(Problem::not_found());
        };
        // An empty payload is POST-as-GET; `{}` asks for validation.
        let wants_validation = !request.payload.is_empty();
        if wants_validation
            && authz_status(&authorization) == "pending"
            && directory
                .state
                .acme_server
                .start_platform_validation(id, kind)
                .await?
        {
            authorization.processing = true;
            authorization.challenge = Some((*kind).to_owned());
            let key_authorization =
                format!("{}.{}", authorization.token, thumbprint(&request.jwk)?.0);
            tokio::spawn(validate(
                Arc::clone(&directory),
                authorization.clone(),
                kind,
                key_authorization,
            ));
        }
        let mut response = json_response(
            StatusCode::OK,
            None,
            &challenge_body(&base, &authorization, kind),
        );
        if let Ok(link) = HeaderValue::from_str(&format!("<{base}/authz/{id}>;rel=\"up\"")) {
            response.headers_mut().insert(header::LINK, link);
        }
        Ok(response)
    }
    .await;
    respond(&base, result)
}

// ----------------------------------------------------------------------------- validation

/// Validates a challenge (a few attempts) and records the result.
async fn validate(
    directory: DirectoryRef,
    authorization: PlatformAuthorization,
    kind: &'static str,
    key_authorization: String,
) {
    let mut outcome = Err(("serverInternal", "no attempt".to_owned()));
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(ATTEMPT_PAUSE).await;
        }
        outcome = match kind {
            "http-01" => http01(&directory, &authorization, &key_authorization).await,
            _ => dns01(&directory, &authorization.name, &key_authorization).await,
        };
        if outcome.is_ok() {
            break;
        }
    }
    let error = outcome
        .err()
        .map(|(kind, detail)| problem_json(kind, &detail));
    match &error {
        None => {
            tracing::info!(name = %authorization.name, challenge = kind, "platform ACME authorization valid");
        }
        Some(error) => {
            tracing::info!(name = %authorization.name, challenge = kind, %error, "platform ACME validation failed");
        }
    }
    if let Err(err) = directory
        .state
        .acme_server
        .finish_platform_validation(authorization.id, error.as_deref())
        .await
    {
        tracing::error!(error = %err, "cannot record a platform ACME validation");
    }
}

type Validation = Result<(), (&'static str, String)>;

/// HTTP-01: `GET http://{name}/.well-known/acme-challenge/{token}` on the name's addresses must
/// answer the key authorization. Redirects are not followed.
async fn http01(
    directory: &Directory,
    authorization: &PlatformAuthorization,
    key_authorization: &str,
) -> Validation {
    let name = &authorization.name;
    let addresses = directory
        .resolver
        .lookup_ip(format!("{name}."))
        .await
        .map_err(|e| ("dns", format!("cannot resolve {name}: {e}")))?;
    let mut last = ("connection", format!("{name} has no address"));
    for ip in addresses.iter().take(4) {
        let address = SocketAddr::new(ip, directory.config.http_port);
        let path = format!("/.well-known/acme-challenge/{}", authorization.token);
        match tokio::time::timeout(HTTP01_TIMEOUT, http_get(address, name, &path)).await {
            Ok(Ok((status, body))) if status == StatusCode::OK => {
                if body.trim_ascii() == key_authorization.as_bytes() {
                    return Ok(());
                }
                last = (
                    "incorrectResponse",
                    format!("{address} answered a different key authorization"),
                );
            }
            Ok(Ok((status, _))) => {
                last = ("incorrectResponse", format!("{address} answered {status}"));
            }
            Ok(Err(e)) => last = ("connection", format!("{address}: {e}")),
            Err(_) => last = ("connection", format!("{address}: timeout")),
        }
    }
    Err(last)
}

async fn http_get(
    address: SocketAddr,
    host: &str,
    path: &str,
) -> Result<(StatusCode, Vec<u8>), String> {
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
            .await
            .map_err(|e| e.to_string())?;
    let driver = tokio::spawn(connection);
    let request = hyper::Request::get(path)
        .header(header::HOST, host)
        .header(header::USER_AGENT, "opngw-acme-directory")
        .body(http_body_util::Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    let body = http_body_util::Limited::new(response.into_body(), HTTP01_MAX_BODY)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();
    driver.abort();
    Ok((status, body))
}

/// The TXT value of a DNS-01 challenge: base64url(SHA-256(key authorization)).
fn dns01_value(key_authorization: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, key_authorization.as_bytes()))
}

/// DNS-01: a TXT record at `_acme-challenge.{name}` must hold the digest of the key
/// authorization.
async fn dns01(directory: &Directory, name: &str, key_authorization: &str) -> Validation {
    use hickory_resolver::proto::rr::RData;
    let fqdn = format!("_acme-challenge.{name}.");
    let expected = dns01_value(key_authorization);
    let found = match directory.resolver.txt_lookup(fqdn.as_str()).await {
        Ok(found) => found
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(
                    txt.txt_data
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect::<Vec<_>>(),
        Err(e) if e.is_no_records_found() => Vec::new(),
        Err(e) => return Err(("dns", format!("{fqdn}: {e}"))),
    };
    if found.contains(&expected) {
        Ok(())
    } else {
        Err((
            "incorrectResponse",
            format!("no matching TXT record at {fqdn} ({} found)", found.len()),
        ))
    }
}

// ----------------------------------------------------------------------------- issuance

/// The listener CA; created under the root on first use (the root key must be online then).
async fn listener_ca(state: &AppState) -> AcmeResult<Authority> {
    use crate::ca::CaError;
    let unavailable =
        |detail: String| Problem::new(StatusCode::SERVICE_UNAVAILABLE, "serverInternal", detail);
    match crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), LISTENER_CA).await {
        Ok(ca) => return Ok(ca),
        Err(CaError::NotSetUp) => {}
        Err(e) => return Err(unavailable(format!("listener CA: {e}"))),
    }
    let root = crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), ROOT_CA)
        .await
        .map_err(|e| match e {
            CaError::KeyOffline => unavailable(
                "the listener CA does not exist yet and the root key is offline: bring the root \
                 online once to create it"
                    .into(),
            ),
            other => unavailable(other.to_string()),
        })?;
    let vault = state.vault.as_ref().ok_or_else(Problem::internal)?;
    let ca = root
        .new_intermediate("opngw public listener CA", KeyAlgorithm::EcdsaP256, 1095)
        .map_err(|e| unavailable(e.to_string()))?;
    let stored = StoredCa {
        id: LISTENER_CA.into(),
        parent_id: Some(ROOT_CA.into()),
        cert_der: ca.cert.to_vec(),
        sealed_key: Some(
            vault
                .seal(&format!("ca:{LISTENER_CA}"), &ca.key_pkcs8())
                .map_err(|_| Problem::internal())?,
        ),
        crl_number: 0,
        offline_crl: None,
    };
    let entry = AuditEntry::new(None, "pki.ca_create", format!("ca:{LISTENER_CA}"))
        .after(json!({ "parent": ROOT_CA, "purpose": "platform ACME directory" }));
    if state.pki.add_authority(&stored, entry).await.is_ok() {
        tracing::info!("listener CA created for the platform ACME directory");
    }
    // Created here or concurrently by another request.
    crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), LISTENER_CA)
        .await
        .map_err(|e| unavailable(format!("listener CA: {e}")))
}

#[derive(Deserialize)]
struct Finalize {
    csr: String,
}

async fn finalize(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(
            &directory,
            &base,
            &format!("/finalize/{id}"),
            &headers,
            &body,
        )
        .await?;
        let order = own_order(&directory, &request, id).await?;
        let input: Finalize = request.json()?;
        let not_ready =
            || Problem::new(StatusCode::FORBIDDEN, "orderNotReady", "order is not ready");
        if order_status(&order) != "ready" {
            return Err(not_ready());
        }
        let store = &directory.state.acme_server;
        if !store
            .transition_platform_order(id, "ready", "processing")
            .await?
        {
            return Err(not_ready());
        }
        let issued = issue(&directory, &order, &input.csr).await;
        let (serial, chain_pem) = match issued {
            Ok(issued) => issued,
            Err(problem) => {
                // The client may try again with another CSR.
                store
                    .transition_platform_order(id, "processing", "ready")
                    .await?;
                return Err(problem);
            }
        };
        if !store
            .complete_platform_order(id, &serial, &chain_pem)
            .await?
        {
            return Err(not_ready());
        }
        let order = PlatformOrder {
            status: "valid".into(),
            certificate_serial: Some(serial),
            certificate_pem: Some(chain_pem),
            ..order
        };
        let authorizations = store.platform_authorizations(id).await?;
        Ok(json_response(
            StatusCode::OK,
            Some(&format!("{base}/order/{id}")),
            &order_body(&base, &order, &authorizations),
        ))
    }
    .await;
    respond(&base, result)
}

/// Issues the certificate of an order from the listener CA; returns serial and chain (PEM).
async fn issue(
    directory: &Directory,
    order: &PlatformOrder,
    csr: &str,
) -> AcmeResult<(String, String)> {
    let state = &directory.state;
    let csr_pem = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        base64::engine::general_purpose::STANDARD.encode(b64(csr)?)
    );
    let names: Vec<String> = order.identifiers.iter().map(|i| i.value.clone()).collect();
    let common_name = names
        .iter()
        .find(|n| n.len() <= 64)
        .cloned()
        .unwrap_or_else(|| "opngw ACME certificate".into());
    let ca = listener_ca(state).await?;
    // Names always come from the order; only the public key is taken from the CSR.
    let leaf = LeafRequest {
        profile: Profile::Server,
        common_name: common_name.clone(),
        subject_alt_names: names.clone(),
        validity_days: directory.config.validity_days,
        key: KeySource::Csr(csr_pem),
    };
    let issued = ca
        .issue(&leaf, &revocation(state, LISTENER_CA))
        .map_err(|e| Problem::new(StatusCode::BAD_REQUEST, "badCSR", e.to_string()))?;
    let chain_pem = export::bundle(&issued.cert, &issued.chain);
    let stored = StoredCert {
        serial: issued.serial.clone(),
        ca_id: LISTENER_CA.into(),
        tenant_id: None,
        profile: "server".into(),
        common_name,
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
    .after(json!({ "profile": "server", "names": names, "platform_acme_order": order.id }));
    state.pki.add_certificate(&stored, Some(entry)).await?;
    Ok((issued.serial, chain_pem))
}

async fn certificate(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let path = format!("/certificate/{id}");
        let request = verify(&directory, &base, &path, &headers, &body).await?;
        let order = own_order(&directory, &request, id).await?;
        let pem = order.certificate_pem.ok_or_else(Problem::not_found)?;
        let mut response = pem.into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/pem-certificate-chain"),
        );
        Ok(response)
    }
    .await;
    respond(&base, result)
}

// ----------------------------------------------------------------------------- revocation

#[derive(Deserialize)]
struct Revoke {
    certificate: String,
    reason: Option<u8>,
}

/// The certificate's public key as a JWK (EC P-256/P-384, Ed25519, RSA).
fn certificate_jwk(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<Value> {
    use x509_parser::public_key::PublicKey;
    const P256: &str = "1.2.840.10045.3.1.7";
    const P384: &str = "1.3.132.0.34";
    const ED25519: &str = "1.3.101.112";
    let spki = cert.public_key();
    let strip = |bytes: &[u8]| {
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        URL_SAFE_NO_PAD.encode(&bytes[start..])
    };
    if spki.algorithm.algorithm.to_id_string() == ED25519 {
        return Some(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(&spki.subject_public_key.data),
        }));
    }
    match spki.parsed().ok()? {
        PublicKey::RSA(key) => Some(json!({
            "kty": "RSA",
            "n": strip(key.modulus),
            "e": strip(key.exponent),
        })),
        PublicKey::EC(point) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|oid| oid.to_id_string())?;
            let (crv, size) = match curve.as_str() {
                P256 => ("P-256", 32),
                P384 => ("P-384", 48),
                _ => return None,
            };
            let data = point.data();
            if data.len() != 1 + 2 * size || data[0] != 4 {
                return None;
            }
            Some(json!({
                "kty": "EC",
                "crv": crv,
                "x": URL_SAFE_NO_PAD.encode(&data[1..=size]),
                "y": URL_SAFE_NO_PAD.encode(&data[1 + size..]),
            }))
        }
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Revokes a certificate of this directory: signed by the account that ordered it, or with the
/// certificate's own key (RFC 8555 §7.6).
async fn revoke_cert(
    State(directory): State<DirectoryRef>,
    Base(base): Base,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let request = verify(&directory, &base, "/revoke-cert", &headers, &body).await?;
        let input: Revoke = request.json()?;
        if input.reason.is_some_and(|r| r == 7 || r > 10) {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "badRevocationReason",
                "unsupported revocation reason",
            ));
        }
        let der = b64(&input.certificate)?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|_| Problem::malformed("invalid certificate"))?;
        let serial = hex(cert.tbs_certificate.raw_serial());
        let state = &directory.state;
        let stored = state
            .pki
            .certificate(&serial)
            .await?
            .filter(|c| c.ca_id == LISTENER_CA && c.cert_der == der)
            .ok_or_else(Problem::not_found)?;
        let authorized = match &request.account {
            Some(account) => state
                .acme_server
                .platform_order_by_serial(&serial)
                .await?
                .is_some_and(|o| o.account_id == account.id),
            None => certificate_jwk(&cert)
                .map(|jwk| thumbprint(&jwk).map(|t| t.0))
                .transpose()?
                .is_some_and(|t| thumbprint(&request.jwk).is_ok_and(|own| own.0 == t)),
        };
        if !authorized {
            return Err(Problem::unauthorized(
                "only the ordering account or the certificate's key may revoke it",
            ));
        }
        if stored.revoked_at.is_some() {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "alreadyRevoked",
                "the certificate is already revoked",
            ));
        }
        let entry = AuditEntry::new(None, "certificate.revoke", format!("certificate:{serial}"))
            .after(json!({ "platform_acme": true, "reason": input.reason }));
        state
            .pki
            .revoke_platform_certificate(LISTENER_CA, &serial, entry)
            .await?;
        Ok(StatusCode::OK.into_response())
    }
    .await;
    respond(&base, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_match_names_at_or_below() {
        let domains = vec!["opngw.lab".to_owned(), "app.lab".to_owned()];
        assert!(allowed(&domains, "opngw.lab"));
        assert!(allowed(&domains, "admin.opngw.lab"));
        assert!(allowed(&domains, "a.b.app.lab"));
        assert!(!allowed(&domains, "evilopngw.lab"));
        assert!(!allowed(&domains, "lab"));
        assert!(!allowed(&domains, "example.com"));
    }

    #[test]
    fn identifiers_are_checked() {
        let domains = vec!["opngw.lab".to_owned()];
        let id = |kind: &str, value: &str| Identifier {
            kind: kind.into(),
            value: value.into(),
        };
        assert_eq!(
            order_identifier(&domains, &id("dns", "Shop.OPNGW.lab.")).unwrap(),
            ("shop.opngw.lab".to_owned(), "shop.opngw.lab".to_owned())
        );
        assert_eq!(
            order_identifier(&domains, &id("dns", "*.apps.opngw.lab")).unwrap(),
            ("*.apps.opngw.lab".to_owned(), "apps.opngw.lab".to_owned())
        );
        for (kind, value) in [
            ("dns", "shop.example.com"),
            ("dns", "a.*.opngw.lab"),
            ("dns", "10.0.0.1"),
            ("ip", "10.0.0.1"),
            ("dns", "*.lab"),
        ] {
            assert!(
                order_identifier(&domains, &id(kind, value)).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn base_url_follows_known_hosts_only() {
        let names = vec!["control".to_owned(), "acme.opngw.lab".to_owned()];
        assert_eq!(
            base_url(&names, 8446, Some("ACME.opngw.lab:8446")),
            "https://acme.opngw.lab:8446/acme/platform"
        );
        assert_eq!(
            base_url(&names, 8446, Some("evil.example:8446")),
            "https://control:8446/acme/platform"
        );
        assert_eq!(base_url(&names, 443, None), "https://control/acme/platform");
    }

    #[test]
    fn dns01_value_matches_rfc_8555_example_shape() {
        // base64url without padding of a SHA-256 digest: 43 characters.
        let value = dns01_value("token.thumbprint");
        assert_eq!(value.len(), 43);
        assert!(!value.contains('='));
    }

    #[test]
    fn certificate_jwk_matches_the_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.opngw.lab".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
        let jwk = certificate_jwk(&parsed).unwrap();
        let raw = key.public_key_raw();
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["x"], URL_SAFE_NO_PAD.encode(&raw[1..33]));
        assert_eq!(jwk["y"], URL_SAFE_NO_PAD.encode(&raw[33..]));
        thumbprint(&jwk).unwrap();
    }
}
