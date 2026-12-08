//! Forwarding of a single request to a target (PLAN §5.1, M1 subset).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use opngw_core::config::Limits;
use opngw_core::ratelimit::RateKey;
use uuid::Uuid;

use crate::auth::identity::{self, IdentitySigner};
use crate::auth::{AuthTables, Denied, Principal};
use crate::metrics::Metrics;
use crate::ratelimit::{Limiter, client_key};
use crate::router::{is_safe_path, normalize_request_host};
use crate::routing::Routing;

/// Boxed error type of request and response bodies.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
/// Body type used between client, gateway and target.
pub type Body = BoxBody<Bytes, BoxError>;

/// Concrete inbound request body (zero-allocation for HTTP/1.1 & HTTP/2, buffered for HTTP/3).
#[derive(Debug)]
pub enum InboundBody {
    /// Hyper stream from HTTP/1.1 or HTTP/2.
    Hyper(Incoming),
    /// Buffered body from HTTP/3 (QUIC).
    Full(Full<Bytes>),
}

impl InboundBody {
    /// Wraps buffered bytes as an inbound request body.
    #[must_use]
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self::Full(Full::new(bytes))
    }
}

impl hyper::body::Body for InboundBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Hyper(inner) => std::pin::Pin::new(inner).poll_frame(cx),
            Self::Full(inner) => std::pin::Pin::new(inner).poll_frame(cx).map(|opt| {
                opt.map(|res| match res {
                    Ok(frame) => Ok(frame),
                    Err(never) => match never {},
                })
            }),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(inner) => inner.is_end_stream(),
            Self::Full(inner) => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Hyper(inner) => inner.size_hint(),
            Self::Full(inner) => inner.size_hint(),
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Headers that apply to a single connection and must not be forwarded (RFC 9110 §7.6.1).
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
];

/// Prefix of headers reserved for opngw (e.g. the identity header in M3); never accepted from clients.
const RESERVED_PREFIX: &str = "x-opngw-";

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static RATELIMIT: HeaderName = HeaderName::from_static("ratelimit");
static RATELIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");
static X_OPNGW_IDENTITY: HeaderName = HeaderName::from_static("x-opngw-identity");
static X_OPNGW_LEAKED_CREDENTIAL: HeaderName = HeaderName::from_static("x-opngw-leaked-credential");
static CSP_REPORT_ONLY: HeaderName = HeaderName::from_static("content-security-policy-report-only");

/// Path of the identity key set served by every gateway.
pub const JWKS_PATH: &str = "/.well-known/opngw/jwks.json";

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reasons why the gateway answers itself instead of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    BadRequest,
    Unauthorized {
        invalid: bool,
    },
    Forbidden,
    /// The token is not for an organization.
    NoOrganization,
    /// The person lacks a permission.
    NoPermission,
    NotFound,
    PayloadTooLarge,
    NoHealthyTarget,
    BadGateway,
    GatewayTimeout,
    TooManyRequests(Throttle),
    /// A firewall rule blocked the request with this status.
    Blocked(u16),
    /// A `challenge` rule or adaptive `DDoS` mitigation matched a client without clearance
    /// (browsers get the challenge page with the given leading-zero-bit difficulty).
    Challenge(u32),
    /// The selected API version is retired.
    Gone,
    /// The route's tenant is pinned to another data region (ADR-0042).
    Misdirected,
    /// Zero Trust IAP session is missing (browsers redirect to login; non-browsers get 401).
    ZeroTrustLogin,
    /// Zero Trust IAP policy rejected the authenticated identity (403 with machine reason).
    ZeroTrustDenied(&'static str),
    /// The route's component sleeps and did not start in time, or too many requests wait for it
    /// (ADR-0085).
    ColdStart(crate::wake::HoldError),
    /// A public bucket only serves reads of objects (ADR-0127).
    Bucket(crate::bucket::Refusal),
    /// The route's isolate host has the most requests in flight it takes (ADR-0086 addendum
    /// 2026-12-08).
    IsolateHostBusy,
}

/// `Retry-After` of a request no target could take (`no_healthy_target`).
const NO_TARGET_RETRY_AFTER_SECONDS: u32 = 2;

/// `Retry-After` of a request its isolate host had no room for (`isolate_host_busy`).
const HOST_BUSY_RETRY_AFTER_SECONDS: u32 = 1;

/// State of the tightest rate limit of a request (for `RateLimit` headers and `Retry-After`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Throttle {
    /// Policy name in the `RateLimit` headers: the route key or `rule`.
    key: &'static str,
    requests: u32,
    window_seconds: u32,
    remaining: u32,
    reset: u32,
}

impl Throttle {
    /// `RateLimit-Policy` and `RateLimit` (draft-ietf-httpapi-ratelimit-headers).
    fn insert_headers(self, headers: &mut HeaderMap) {
        let name = self.key;
        let policy = format!("\"{name}\";q={};w={}", self.requests, self.window_seconds);
        let state = format!("\"{name}\";r={};t={}", self.remaining, self.reset);
        if let (Ok(policy), Ok(state)) = (
            HeaderValue::from_str(&policy),
            HeaderValue::from_str(&state),
        ) {
            headers.insert(RATELIMIT_POLICY.clone(), policy);
            headers.insert(RATELIMIT.clone(), state);
        }
    }
}

impl Reject {
    const fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized { .. } | Self::ZeroTrustLogin => StatusCode::UNAUTHORIZED,
            Self::Forbidden
            | Self::NoOrganization
            | Self::NoPermission
            | Self::Challenge(_)
            | Self::ZeroTrustDenied(_) => StatusCode::FORBIDDEN,
            Self::Gone => StatusCode::GONE,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::NoHealthyTarget | Self::ColdStart(_) | Self::IsolateHostBusy => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::BadGateway => StatusCode::BAD_GATEWAY,
            Self::GatewayTimeout => StatusCode::GATEWAY_TIMEOUT,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Bucket(refusal) => match refusal {
                crate::bucket::Refusal::Method => StatusCode::METHOD_NOT_ALLOWED,
                crate::bucket::Refusal::Listing | crate::bucket::Refusal::NotPublic => {
                    StatusCode::NOT_FOUND
                }
                crate::bucket::Refusal::TlsVersion => StatusCode::FORBIDDEN,
            },
            Self::Blocked(status) => match StatusCode::from_u16(status) {
                Ok(status) => status,
                Err(_) => StatusCode::FORBIDDEN,
            },
        }
    }

    const fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Unauthorized { .. } | Self::ZeroTrustLogin => "unauthorized",
            Self::Forbidden => "insufficient_scope",
            Self::NoOrganization => "organization_required",
            Self::NoPermission => "insufficient_permission",
            Self::NotFound => "no_route",
            Self::PayloadTooLarge => "payload_too_large",
            Self::NoHealthyTarget => "no_healthy_target",
            Self::IsolateHostBusy => "isolate_host_busy",
            Self::BadGateway => "bad_gateway",
            Self::GatewayTimeout => "gateway_timeout",
            Self::TooManyRequests(_) => "rate_limited",
            Self::Blocked(_) => "blocked",
            Self::Challenge(_) => "challenge_required",
            Self::Gone => "version_retired",
            Self::Misdirected => "wrong_region",
            Self::ZeroTrustDenied(reason) => reason,
            Self::ColdStart(error) => error.code(),
            Self::Bucket(refusal) => match refusal {
                crate::bucket::Refusal::Method => "method_not_allowed",
                crate::bucket::Refusal::Listing | crate::bucket::Refusal::NotPublic => "not_found",
                crate::bucket::Refusal::TlsVersion => "tls_version_too_low",
            },
        }
    }

    fn response(self, request_id: &str) -> Response<Body> {
        let body = format!(
            r#"{{"error":"{}","request_id":"{request_id}"}}"#,
            self.code()
        );
        let mut response = Response::new(full(body));
        *response.status_mut() = self.status();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        // RFC 6750 §3: tell clients how to authenticate, without revealing why a credential failed.
        let challenge = match self {
            Self::Unauthorized { invalid: false } | Self::ZeroTrustLogin => {
                Some(r#"Bearer realm="opngw""#)
            }
            Self::Unauthorized { invalid: true } => {
                Some(r#"Bearer realm="opngw", error="invalid_token""#)
            }
            Self::Forbidden => Some(r#"Bearer realm="opngw", error="insufficient_scope""#),
            _ => None,
        };
        if let Some(challenge) = challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        if let Self::TooManyRequests(throttle) = self {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(throttle.reset));
        }
        if let Self::ColdStart(_) = self {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(crate::wake::RETRY_AFTER_SECONDS),
            );
        }
        // No target right now, e.g. an isolate host starting again (its pool stays, empty, for
        // up to a minute; opngw ADR-0086 addendum 2026-12-08): worth trying again shortly.
        if let Self::NoHealthyTarget = self {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(NO_TARGET_RETRY_AFTER_SECONDS),
            );
        }
        if let Self::IsolateHostBusy = self {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(HOST_BUSY_RETRY_AFTER_SECONDS),
            );
        }
        if let Self::Bucket(crate::bucket::Refusal::Method) = self {
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        }
        response
    }
}

pub(crate) fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

/// What happened to a request; used for logs and metrics.
#[derive(Debug, Default)]
struct Trace {
    route: Option<Arc<str>>,
    /// Pool of the selected route (request metrics of application components, ADR-0158).
    pool: Option<Arc<crate::pool::Pool>>,
    target: Option<String>,
    auth_method: Option<&'static str>,
    /// API key id or OAuth client id (no personal data, PLAN §5.10).
    credential: Option<String>,
    /// Tightest rate limit seen.
    rate: Option<Throttle>,
    /// Tenant of the route (security events).
    tenant: Option<String>,
    /// Data region of the tenant: its records stay on this gateway (ADR-0042).
    region: Option<String>,
    /// Firewall rules that matched.
    firewall: Vec<crate::firewall::Hit>,
    /// API version of the route (response headers).
    version: Option<opngw_core::config::RouteVersion>,
    /// Owning API id (usage metering for both versioned and unversioned routes, M13).
    api: Option<String>,
    /// CORS of the route and the allowed origin of the request (response headers).
    cors: Option<(Arc<crate::transform::Cors>, HeaderValue)>,
    /// Sanitized request sample captured for rule simulation (M11; in-memory only).
    sample: Option<opngw_core::regional::TrafficSample>,
    /// Normalized request MIME type captured for API discovery (M11).
    request_content_type: Option<String>,
    /// Learned JSON request body schema (types only, no values) for API discovery (M11).
    body_schema: Option<opngw_waf::discovery::LearnedSchema>,
    /// Signed `Set-Cookie` value for an admitted waiting room session (M12).
    waiting_room_cookie: Option<String>,
    /// Signed `Set-Cookie` value for a newly minted Zero Trust IAP session (M14).
    zero_trust_cookie: Option<String>,
}

/// What is recorded about a handled request.
struct Handled<'a> {
    request_id: &'a str,
    method: &'a http::Method,
    route: &'a str,
    status: u16,
    duration_us: u64,
    client: &'a str,
    at_ms: i64,
}

/// Routes and forwards requests.
#[derive(Debug)]
pub struct Gateway {
    routing: Arc<Routing>,
    signer: Arc<IdentitySigner>,
    client: Client<HttpConnector, Body>,
    /// HTTP/2 without TLS (h2c), for pools with `protocol = "http2"`.
    client_h2: Client<HttpConnector, Body>,
    limits: Limits,
    metrics: Arc<Metrics>,
    limiter: Limiter,
    geoip: Option<Arc<crate::geoip::GeoIp>>,
    leaked: Option<Arc<crate::leaked::LeakedStore>>,
    crawlers: crate::crawler::Crawlers,
    bots: crate::bot::BotTracker,
    used_challenges: crate::challenge::UsedChallenges,
    ddos: crate::ddos::AdaptiveDdos,
    waiting_rooms: crate::waiting_room::WaitingRooms,
    spam: crate::spam::Spam,
    sequences: crate::sequence::SequenceTracker,
    /// The gateway itself, for requests it makes to its own hosts (image sources, ADR-0131).
    this: std::sync::OnceLock<std::sync::Weak<Gateway>>,
}

impl Gateway {
    /// The routing tables in effect.
    #[must_use]
    pub fn routing(&self) -> &Arc<Routing> {
        &self.routing
    }

    /// Lets the gateway send requests to its own hosts (`/cdn-cgi/image/` sources, ADR-0131).
    pub fn bind_self(self: &Arc<Self>) {
        let _ = self.this.set(Arc::downgrade(self));
    }

    /// The gateway as an `Arc`, once [`Gateway::bind_self`] ran.
    pub(crate) fn this(&self) -> Option<Arc<Self>> {
        self.this.get().and_then(std::sync::Weak::upgrade)
    }

    /// The rate limit counters (shared with the region by [`crate::gossip`]).
    #[must_use]
    pub const fn limiter(&self) -> &Limiter {
        &self.limiter
    }

    /// Creates the gateway with pooled HTTP/1.1 and HTTP/2 clients for the targets.
    #[must_use]
    pub fn new(
        routing: Arc<Routing>,
        signer: Arc<IdentitySigner>,
        limits: Limits,
        metrics: Arc<Metrics>,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = |http2: bool| {
            Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(limits.upstream_idle_per_target)
                .pool_idle_timeout(UPSTREAM_IDLE_TIMEOUT)
                .pool_timer(TokioTimer::new())
                .timer(TokioTimer::new())
                .http2_only(http2)
                .build(connector.clone())
        };
        Self {
            routing,
            signer,
            client: client(false),
            client_h2: client(true),
            limits,
            metrics,
            limiter: Limiter::default(),
            geoip: None,
            leaked: None,
            crawlers: crate::crawler::Crawlers::default(),
            bots: crate::bot::BotTracker::default(),
            used_challenges: crate::challenge::UsedChallenges::default(),
            ddos: crate::ddos::AdaptiveDdos::default(),
            waiting_rooms: crate::waiting_room::WaitingRooms::default(),
            spam: crate::spam::Spam::default(),
            sequences: crate::sequence::SequenceTracker::default(),
            this: std::sync::OnceLock::new(),
        }
    }

    /// Uses this resolver for crawler checks (tests).
    #[must_use]
    pub fn with_resolver(mut self, resolver: crate::crawler::Resolver) -> Self {
        self.crawlers = crate::crawler::Crawlers::new(resolver);
        self
    }

    /// Uses country and network databases for the rule fields `ip.country`, `ip.asn` and `ip.as_org`.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Option<Arc<crate::geoip::GeoIp>>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Uses local password hash lists for leaked-credential checks on sign-in routes (M11).
    #[must_use]
    pub fn with_leaked(mut self, leaked: Option<Arc<crate::leaked::LeakedStore>>) -> Self {
        self.leaked = leaked;
        self
    }

    /// Sends the request to the target over plain HTTP or mTLS and HTTP/1.1 or HTTP/2, bounded by
    /// `timeout`.
    async fn send(
        &self,
        (tls, http2, tls_name): (bool, bool, Option<&str>),
        request: Request<Body>,
        timeout: Duration,
    ) -> Result<
        Result<
            Result<Response<Incoming>, hyper_util::client::legacy::Error>,
            tokio::time::error::Elapsed,
        >,
        Reject,
    > {
        let future = if tls {
            // No trust anchors (PKI not set up / no upstream_tls): never fall back to plain HTTP.
            let upstream = self.routing.upstream();
            let client = match tls_name {
                Some(name) => upstream.client_named(http2, name),
                None => upstream.client(http2),
            }
            .ok_or(Reject::BadGateway)?;
            client.request(request)
        } else if http2 {
            self.client_h2.request(request)
        } else {
            self.client.request(request)
        };
        Ok(tokio::time::timeout(timeout, future).await)
    }

    /// Applies the route's rate limits with the given keys; the tightest one goes into the trace.
    /// Counts the request against the route's quotas (day/month, counted centrally).
    fn quota(
        &self,
        route: &crate::router::Route,
        client: &str,
        credential: Option<&str>,
        trace: &mut Trace,
    ) -> Result<(), Reject> {
        if route.quotas.is_empty() {
            return Ok(());
        }
        // Client addresses leave the gateway only hashed.
        let hashed = || format!("ip:{}", &crate::auth::sha256_hex(client.as_bytes())[..16]);
        let tenant = route.tenant.as_deref().unwrap_or_default();
        for (id, quota) in &route.quotas {
            let key = match quota.key {
                RateKey::Credential => {
                    credential.map_or_else(hashed, |c| format!("credential:{c}"))
                }
                RateKey::Ip => hashed(),
                RateKey::Route => String::new(),
            };
            let decision = self
                .routing
                .quotas()
                .check(id, quota, tenant, &key, unix_now());
            if !decision.allowed {
                self.metrics.rate_limited(&route.id, "quota");
                let throttle = Throttle {
                    key: quota.period.as_str(),
                    requests: u32::try_from(quota.requests).unwrap_or(u32::MAX),
                    window_seconds: u32::try_from(decision.reset).unwrap_or(u32::MAX),
                    remaining: 0,
                    reset: u32::try_from(decision.reset).unwrap_or(u32::MAX),
                };
                trace.rate = Some(throttle);
                return Err(Reject::TooManyRequests(throttle));
            }
        }
        Ok(())
    }

    /// Counts the rate limits of matching `rate_limit` rules, then applies the firewall verdict.
    fn firewall_checks(
        &self,
        verdict: &mut crate::firewall::Outcome,
        trace: &mut Trace,
    ) -> Result<(), Reject> {
        for check in verdict.rate.drain(..) {
            let id = format!("fw:{}", check.rule);
            let decision = self.limiter.check(&id, &check.limit, &check.key);
            let throttle = Throttle {
                key: "rule",
                requests: check.limit.requests,
                window_seconds: check.limit.window_seconds,
                remaining: decision.remaining,
                reset: decision.reset,
            };
            if !decision.allowed {
                trace.firewall.push(crate::firewall::Hit {
                    rule: check.rule,
                    action: "rate_limit",
                    location: None,
                });
                trace.rate = Some(throttle);
                return Err(Reject::TooManyRequests(throttle));
            }
            if decision.remaining != u32::MAX
                && trace.rate.is_none_or(|t| decision.remaining < t.remaining)
            {
                trace.rate = Some(throttle);
            }
        }
        firewall_verdict(verdict, trace)
    }

    fn limit(
        &self,
        route: &crate::router::Route,
        keys: &[RateKey],
        client: &str,
        credential: Option<&str>,
        trace: &mut Trace,
    ) -> Result<(), Reject> {
        for (rule_id, rule) in route
            .rate_limits
            .iter()
            .filter(|(_, r)| keys.contains(&r.key))
        {
            let value = match rule.key {
                RateKey::Ip => format!("ip:{client}"),
                RateKey::Route => String::new(),
                RateKey::Credential => {
                    credential.map_or_else(|| format!("ip:{client}"), |c| format!("credential:{c}"))
                }
            };
            let decision = self.limiter.check(rule_id, rule, &value);
            let throttle = Throttle {
                key: rule.key.as_str(),
                requests: rule.requests,
                window_seconds: rule.window_seconds,
                remaining: decision.remaining,
                reset: decision.reset,
            };
            if !decision.allowed {
                self.metrics.rate_limited(&route.id, rule.key.as_str());
                trace.rate = Some(throttle);
                return Err(Reject::TooManyRequests(throttle));
            }
            let tighter = trace.rate.is_none_or(|t| decision.remaining < t.remaining);
            if decision.remaining != u32::MAX && tighter {
                trace.rate = Some(throttle);
            }
        }
        Ok(())
    }

    /// Default-deny access check of a route; records the outcome in the trace and metrics.
    #[allow(clippy::too_many_arguments)]
    async fn authorize(
        &self,
        active: &crate::routing::Active,
        route: &crate::router::Route,
        headers: &HeaderMap,
        client_cert: Option<&crate::mtls::ClientCert>,
        host: Option<&str>,
        peer: SocketAddr,
        trace: &mut Trace,
    ) -> Result<Option<Principal>, Reject> {
        if let Some(zt) = &route.access.zero_trust {
            return self
                .authorize_zero_trust(active, route, zt, headers, client_cert, host, peer, trace)
                .await
                .map(Some);
        }
        let clients = self.routing.consumer_clients();
        let principal = active
            .auth
            .authenticate_with_mtls(
                &route.access,
                route.tenant.as_deref(),
                headers,
                client_cert,
                &clients,
                unix_now(),
            )
            .await
            .map_err(|denied| {
                self.metrics.auth_failure(&route.id, denied.reason());
                match denied {
                    Denied::Missing => Reject::Unauthorized { invalid: false },
                    Denied::Invalid(_) => Reject::Unauthorized { invalid: true },
                    Denied::Scope => Reject::Forbidden,
                    Denied::Organization => Reject::NoOrganization,
                    Denied::Permission => Reject::NoPermission,
                }
            })?;
        if let Some(p) = &principal {
            trace.auth_method = Some(p.method.as_str());
            trace.credential = p.key_id.clone().or_else(|| p.client_id.clone());
        }
        Ok(principal)
    }

    /// Identity-aware Zero Trust proxy authorization (M14): verifies signed `opngw_zt` cookie or
    /// Bearer directory JWT, enforces CIDR/MFA/email/group/role policies, and mints a cookie on
    /// first Bearer sign-in.
    #[allow(clippy::too_many_arguments)]
    async fn authorize_zero_trust(
        &self,
        active: &crate::routing::Active,
        route: &crate::router::Route,
        zt: &opngw_core::auth::ZeroTrustRule,
        headers: &HeaderMap,
        client_cert: Option<&crate::mtls::ClientCert>,
        host: Option<&str>,
        peer: SocketAddr,
        trace: &mut Trace,
    ) -> Result<Principal, Reject> {
        if let Some(mtls_rule) = &route.access.mtls {
            let clients = self.routing.consumer_clients();
            let cert = client_cert.ok_or(Reject::Unauthorized { invalid: false })?;
            clients
                .verify_for_tenant(route.tenant.as_deref(), cert)
                .map_err(|_| Reject::Unauthorized { invalid: true })?;
            if !cert.matches_subject(&mtls_rule.subjects) {
                return Err(Reject::Unauthorized { invalid: true });
            }
        }
        let host_str = host.unwrap_or_default();
        let now = unix_now();
        let cookies = header_text(headers, &header::COOKIE);
        let keys = self.node_keys(active);
        let revocations = active
            .auth
            .directory(&zt.directory)
            .map_or(&[][..], |d| d.revoked.as_slice());
        let (claims, minted_cookie) = if let Some(claims) =
            crate::zero_trust::verify_cookie(&cookies, &keys, host_str, &zt.directory, now)
                .filter(|c| !crate::zero_trust::revoked(revocations, c))
        {
            (claims, None)
        } else if let Some(jwt) = bearer_jwt(headers) {
            let (raw_claims, _) = active
                .auth
                .verify_directory_jwt(&zt.directory, route.tenant.as_deref(), jwt, now)
                .await
                .map_err(|denied| {
                    self.metrics.auth_failure(&route.id, denied.reason());
                    Reject::Unauthorized { invalid: true }
                })?;
            let exp = now.saturating_add(u64::from(zt.session_ttl_seconds));
            let claims =
                crate::zero_trust::extract_claims(&raw_claims, &zt.directory, host_str, exp);
            if crate::zero_trust::revoked(revocations, &claims) {
                self.metrics.auth_failure(&route.id, "zero_trust_revoked");
                return Err(Reject::Unauthorized { invalid: true });
            }
            let token = crate::zero_trust::issue(&self.signer, &claims, now);
            (
                claims,
                Some(crate::zero_trust::set_cookie(
                    &token,
                    zt.session_ttl_seconds,
                )),
            )
        } else {
            self.metrics.auth_failure(&route.id, "zero_trust_missing");
            return Err(Reject::ZeroTrustLogin);
        };
        if let Err(reason) = crate::zero_trust::evaluate_policy(zt, peer.ip(), &claims) {
            self.metrics.auth_failure(&route.id, reason);
            return Err(Reject::ZeroTrustDenied(reason));
        }
        if let Some(cookie) = minted_cookie {
            trace.zero_trust_cookie = Some(cookie);
        }
        trace.auth_method = Some(crate::auth::Method::ZeroTrust.as_str());
        Ok(Principal {
            method: crate::auth::Method::ZeroTrust,
            subject: claims.sub,
            tenant: route.tenant.clone(),
            key_id: None,
            client_id: None,
            issuer: active
                .auth
                .directory_issuer(&zt.directory)
                .map(str::to_owned),
            organization: None,
            permissions: claims.roles,
            scopes: claims.groups,
            credential_header: Some(header::AUTHORIZATION),
        })
    }

    /// Signed identity token for the target (PLAN §5.5); personal claims (e-mail, name) are never
    /// included.
    fn identity_token(&self, principal: &Principal, audience: &str, request_id: &str) -> String {
        let now = unix_now();
        let mut claims = serde_json::json!({
            "iss": identity::ISSUER,
            "aud": audience,
            "sub": principal.subject,
            "auth_method": principal.method.as_str(),
            "scopes": principal.scopes,
            "iat": now,
            "exp": now + identity::TTL_SECS,
            "jti": Uuid::now_v7().to_string(),
            "request_id": request_id,
        });
        let object = claims.as_object_mut();
        if let Some(object) = object {
            if let Some(tenant) = &principal.tenant {
                object.insert("tenant".into(), tenant.clone().into());
            }
            if let Some(key_id) = &principal.key_id {
                object.insert("key_id".into(), key_id.clone().into());
            }
            if let Some(organization) = &principal.organization {
                object.insert("organization".into(), organization.clone().into());
            }
            if !principal.permissions.is_empty() {
                object.insert("permissions".into(), principal.permissions.clone().into());
            }
            if let Some(client_id) = &principal.client_id {
                object.insert("client_id".into(), client_id.clone().into());
            }
            if let Some(issuer) = &principal.issuer {
                object.insert("issuer".into(), issuer.clone().into());
            }
        }
        self.signer.sign(&claims)
    }

    /// Replaces the caller's secret with the signed identity: the target never sees the secret.
    fn attach_identity(
        &self,
        headers: &mut HeaderMap,
        principal: &Principal,
        pool: &str,
        request_id: &str,
    ) {
        if let Some(header) = &principal.credential_header {
            headers.remove(header);
        }
        let token = self.identity_token(principal, pool, request_id);
        if let Ok(value) = HeaderValue::from_str(&token) {
            headers.insert(X_OPNGW_IDENTITY.clone(), value);
        }
    }

    /// Identity keys of all nodes (from the snapshot) and this node's own.
    fn node_keys(&self, active: &crate::routing::Active) -> Vec<opngw_core::auth::IdentityKey> {
        let own = self.signer.public_key();
        let mut keys = active.auth.identity_keys().to_vec();
        if !keys.iter().any(|k| k.kid == own.kid) {
            keys.push(own.clone());
        }
        keys
    }

    /// `POST /.well-known/opngw/challenge`: checks the proof of work and sets the clearance
    /// cookie, then returns to the page the client came from.
    async fn answer_challenge(
        &self,
        request: Request<InboundBody>,
        host: Option<&str>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, Reject> {
        let host = host.ok_or(Reject::BadRequest)?;
        if request.method() != http::Method::POST {
            return Err(Reject::NotFound);
        }
        let body = Limited::new(request.into_body(), 8 * 1024)
            .collect()
            .await
            .map_err(|_| Reject::PayloadTooLarge)?
            .to_bytes();
        let mut form = std::collections::HashMap::new();
        for (name, value) in url::form_urlencoded::parse(&body) {
            form.insert(name.into_owned(), value.into_owned());
        }
        let field = |name: &str| form.get(name).map_or("", String::as_str);
        let keys = self.node_keys(&self.routing.current());
        let now = unix_now();
        let clearance = if field("mode") == "accessible" {
            crate::challenge::solve_accessible(
                &self.signer,
                &keys,
                field("challenge"),
                field("answer"),
                field("website"),
                (host, peer.ip(), now),
            )
            .and_then(|(token, seed, exp)| {
                self.used_challenges.claim(&seed, exp, now).then_some(token)
            })
        } else {
            crate::challenge::solve(
                &self.signer,
                &keys,
                field("challenge"),
                field("nonce"),
                (host, peer.ip(), now),
            )
        };
        let to = crate::challenge::return_path(field("to"));
        let mut response = Response::new(full(Bytes::new()));
        *response.status_mut() = StatusCode::SEE_OTHER;
        let headers = response.headers_mut();
        if let Ok(location) = HeaderValue::from_str(to) {
            headers.insert(header::LOCATION, location);
        }
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(cookie) = clearance
            .map(|c| crate::challenge::cookie(&c))
            .and_then(|c| HeaderValue::from_str(&c).ok())
        {
            headers.insert(header::SET_COOKIE, cookie);
        }
        Ok(response)
    }

    /// The challenge page for browsers; other clients get the JSON error.
    fn challenge_page(
        &self,
        request: &Request<InboundBody>,
        host: Option<&str>,
        peer: SocketAddr,
        difficulty: u32,
    ) -> Result<Response<Body>, Reject> {
        let html = request
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"));
        let (Some(host), true, true) = (
            host,
            html,
            matches!(*request.method(), http::Method::GET | http::Method::HEAD),
        ) else {
            return Err(Reject::Challenge(difficulty));
        };
        let challenge = crate::challenge::issue_with_difficulty(
            &self.signer,
            host,
            peer.ip(),
            unix_now(),
            difficulty,
        );
        let to = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let (page, nonce) = crate::challenge::page(&challenge, crate::challenge::return_path(to));
        let mut response = Response::new(full(page));
        *response.status_mut() = StatusCode::FORBIDDEN;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(policy) = HeaderValue::from_str(&crate::challenge::policy(&nonce)) {
            headers.insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        Ok(response)
    }

    /// `/.well-known/opngw/jwks.json`: public keys of all gateways (targets verify identity tokens
    /// with it; any gateway may have signed a request).
    fn jwks(&self) -> Response<Body> {
        let keys = self.node_keys(&self.routing.current());
        let mut response = Response::new(full(identity::jwks(&keys).to_string()));
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/jwk-set+json"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        response
    }

    async fn handle_well_known(
        &self,
        active: &crate::routing::Active,
        request: Request<InboundBody>,
        host: Option<&str>,
        peer: SocketAddr,
        trace: &mut Trace,
    ) -> Result<Response<Body>, Reject> {
        match request.uri().path() {
            crate::challenge::CHALLENGE_PATH => self.answer_challenge(request, host, peer).await,
            opngw_waf::scripts::CSP_REPORT_PATH => {
                self.collect_csp_report(active, request, host, trace).await
            }
            crate::zero_trust::SESSION_PATH => {
                self.zero_trust_session(active, request, host, peer).await
            }
            crate::zero_trust::LOGOUT_PATH => Ok(zero_trust_logout(&request)),
            crate::zero_trust::CALLBACK_PATH => {
                self.zero_trust_callback(active, request, host, peer).await
            }
            _ => Err(Reject::NotFound),
        }
    }

    /// `GET /.well-known/opngw/zt/callback`: the user directory sends the browser back with a
    /// code (ADR-0112). The flow cookie must match `state`; the code is exchanged with the PKCE
    /// verifier, the ID token verified (signature, issuer, audience, expiry, nonce), the policy
    /// evaluated, and the session cookie set.
    async fn zero_trust_callback(
        &self,
        active: &crate::routing::Active,
        request: Request<InboundBody>,
        host: Option<&str>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, Reject> {
        if request.method() != http::Method::GET {
            return Err(Reject::NotFound);
        }
        let Some((route, zt)) = active.router_for_host(host).zero_trust_for_host(host) else {
            return Err(Reject::NotFound);
        };
        let directory = active
            .auth
            .directory(&zt.directory)
            .ok_or(Reject::NotFound)?;
        let sign_in = directory
            .sign_in
            .as_ref()
            .filter(|_| zt.login_url.is_none())
            .ok_or(Reject::NotFound)?;
        let host_str = host.unwrap_or_default();
        let now = unix_now();
        let params: std::collections::HashMap<String, String> =
            request.uri().query().map_or_else(Default::default, |q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .into_owned()
                    .collect()
            });
        let cookies = header_text(request.headers(), &header::COOKIE);
        let keys = self.node_keys(active);
        let denied = |reason: &'static str| {
            self.metrics.auth_failure(&route.id, reason);
            Reject::ZeroTrustDenied(reason)
        };
        let flow = crate::zero_trust::verify_flow(&cookies, &keys, host_str, &zt.directory, now)
            .ok_or_else(|| denied("sign_in_expired"))?;
        if !params
            .get("state")
            .is_some_and(|s| crate::zero_trust::same(s, &flow.state))
        {
            return Err(denied("state_mismatch"));
        }
        // RFC 9207: the answer names the issuer it comes from.
        if params
            .get("iss")
            .is_some_and(|iss| *iss != directory.issuer)
        {
            return Err(denied("issuer_mismatch"));
        }
        let Some(code) = params.get("code").filter(|c| !c.is_empty()) else {
            return Err(denied("sign_in_failed"));
        };
        let client = active.auth.sign_in_client().ok_or(Reject::BadGateway)?;
        let id_token = crate::zero_trust::exchange(client, sign_in, code, &flow)
            .await
            .map_err(|err| {
                tracing::warn!(directory = %zt.directory, error = %err, "zero trust code exchange failed");
                self.metrics.auth_failure(&route.id, "zero_trust_exchange");
                Reject::BadGateway
            })?;
        let raw = active
            .auth
            .verify_id_token(
                &zt.directory,
                route.tenant.as_deref(),
                &id_token,
                &sign_in.client_id,
                now,
            )
            .await
            .map_err(|denied| {
                self.metrics.auth_failure(&route.id, denied.reason());
                Reject::Unauthorized { invalid: true }
            })?;
        if !raw["nonce"]
            .as_str()
            .is_some_and(|n| crate::zero_trust::same(n, &flow.nonce))
        {
            return Err(denied("nonce_mismatch"));
        }
        let exp = now.saturating_add(u64::from(zt.session_ttl_seconds));
        let mut claims = crate::zero_trust::extract_claims(&raw, &zt.directory, host_str, exp);
        if crate::zero_trust::revoked(&directory.revoked, &claims) {
            return Err(Reject::Unauthorized { invalid: true });
        }
        claims.iat = now;
        if let Err(reason) = crate::zero_trust::evaluate_policy(zt, peer.ip(), &claims) {
            return Err(denied(reason));
        }
        let session = crate::zero_trust::issue(&self.signer, &claims, now);
        Ok(signed_in(&session, zt.session_ttl_seconds, &flow.to))
    }

    /// Sends browser HTML `GET`/`HEAD` requests on a Zero Trust route to sign in: the route's own
    /// `login_url`, or the user directory with the authorization code flow (ADR-0112). Other clients
    /// receive `401 Unauthorized`.
    fn zero_trust_login(
        &self,
        auth: &AuthTables,
        route: &crate::router::Route,
        request: &Request<InboundBody>,
        host: Option<&str>,
    ) -> Result<Response<Body>, Reject> {
        let is_html = request
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"));
        let is_nav = matches!(*request.method(), http::Method::GET | http::Method::HEAD);
        let Some(zt) = route
            .access
            .zero_trust
            .as_ref()
            .filter(|_| !crate::upgrade::is_grpc(request.headers()) && is_html && is_nav)
        else {
            return Err(Reject::Unauthorized { invalid: false });
        };
        let return_to = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let mut cookie = None;
        let location = if zt.login_url.is_some() {
            crate::zero_trust::login_redirect(zt, return_to)
        } else if let (Some(sign_in), Some(host)) = (
            auth.directory(&zt.directory)
                .and_then(|d| d.sign_in.as_ref()),
            host.filter(|h| !h.is_empty()),
        ) {
            let (location, flow) = crate::zero_trust::start(
                &self.signer,
                sign_in,
                &zt.directory,
                host,
                return_to,
                unix_now(),
            );
            cookie = Some(flow);
            Some(location)
        } else {
            None
        };
        let Some(location) = location.and_then(|l| HeaderValue::from_str(&l).ok()) else {
            return Err(Reject::Unauthorized { invalid: false });
        };
        let mut resp = Response::new(full(Bytes::new()));
        *resp.status_mut() = StatusCode::FOUND;
        resp.headers_mut().insert(header::LOCATION, location);
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(value) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
            resp.headers_mut().append(header::SET_COOKIE, value);
        }
        Ok(resp)
    }

    /// `POST /.well-known/opngw/zt/session`: exchanges a verified directory JWT (from
    /// `Authorization: Bearer` or form `token=...`) for a signed `opngw_zt` session cookie.
    async fn zero_trust_session(
        &self,
        active: &crate::routing::Active,
        request: Request<InboundBody>,
        host: Option<&str>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, Reject> {
        if request.method() != http::Method::POST {
            return Err(Reject::NotFound);
        }
        let Some((route, zt)) = active.router_for_host(host).zero_trust_for_host(host) else {
            return Err(Reject::NotFound);
        };
        let header_token = bearer_jwt(request.headers()).map(str::to_owned);
        let body = Limited::new(request.into_body(), 16 * 1024)
            .collect()
            .await
            .map_err(|_| Reject::PayloadTooLarge)?
            .to_bytes();
        let mut form = std::collections::HashMap::new();
        if !body.is_empty() {
            for (k, v) in url::form_urlencoded::parse(&body) {
                form.insert(k.into_owned(), v.into_owned());
            }
        }
        let token = header_token
            .or_else(|| form.get("token").cloned())
            .filter(|t| !t.is_empty())
            .ok_or(Reject::Unauthorized { invalid: false })?;
        let now = unix_now();
        let (raw_claims, _) = active
            .auth
            .verify_directory_jwt(&zt.directory, route.tenant.as_deref(), &token, now)
            .await
            .map_err(|_| Reject::Unauthorized { invalid: true })?;
        let exp = now.saturating_add(u64::from(zt.session_ttl_seconds));
        let host_str = host.unwrap_or_default();
        let claims = crate::zero_trust::extract_claims(&raw_claims, &zt.directory, host_str, exp);
        let revocations = active
            .auth
            .directory(&zt.directory)
            .map_or(&[][..], |d| d.revoked.as_slice());
        if crate::zero_trust::revoked(revocations, &claims) {
            return Err(Reject::Unauthorized { invalid: true });
        }
        if let Err(reason) = crate::zero_trust::evaluate_policy(zt, peer.ip(), &claims) {
            return Err(Reject::ZeroTrustDenied(reason));
        }
        let cookie_jwt = crate::zero_trust::issue(&self.signer, &claims, now);
        let cookie = crate::zero_trust::set_cookie(&cookie_jwt, zt.session_ttl_seconds);
        let mut response = if let Some(to) = form.get("to") {
            let mut resp = Response::new(full(Bytes::new()));
            *resp.status_mut() = StatusCode::SEE_OTHER;
            if let Ok(loc) = HeaderValue::from_str(crate::challenge::return_path(to)) {
                resp.headers_mut().insert(header::LOCATION, loc);
            }
            resp
        } else {
            let payload = serde_json::json!({
                "authenticated": true,
                "sub": claims.sub,
                "expires_at": claims.exp,
            })
            .to_string();
            let mut resp = Response::new(full(payload));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, val);
        }
        Ok(response)
    }

    /// Handles one request: route, forward, log and record metrics. Never fails; errors become
    /// JSON responses with a request ID.
    /// Handles one incoming HTTP/1.1 or HTTP/2 request from `peer`.
    pub async fn handle(&self, request: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
        self.handle_body(request.map(InboundBody::Hyper), peer)
            .await
    }

    /// Handles one incoming request (HTTP/1.1, HTTP/2 or HTTP/3).
    pub async fn handle_body(
        &self,
        request: Request<InboundBody>,
        peer: SocketAddr,
    ) -> Response<Body> {
        let start = Instant::now();
        let request_id = Uuid::now_v7().to_string();
        let method = request.method().clone();
        let version = request.version();
        let grpc = crate::upgrade::is_grpc(request.headers());
        // Metered for billing (ADR-0110); bodies without a length count 0.
        let bytes_in = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let mut trace = Trace::default();
        // Logs the request if the client goes away before the response is ready.
        let unfinished = crate::unfinished::RequestGuard::new(crate::unfinished::AccessLine {
            request_id: request_id.clone(),
            method: method.clone(),
            version,
            client: crate::connlimit::pseudonym(peer.ip()),
            start,
        });

        let mut response = match self.forward(request, peer, &request_id, &mut trace).await {
            Ok(response) => response,
            Err(reject) if grpc => crate::upgrade::grpc_error(reject.status(), reject.code()),
            Err(reject) => reject.response(&request_id),
        };
        if let Ok(value) = HeaderValue::from_str(&request_id) {
            response.headers_mut().insert(X_REQUEST_ID.clone(), value);
        }
        if let Some(throttle) = trace.rate {
            throttle.insert_headers(response.headers_mut());
        }
        if let Some(version) = &trace.version {
            crate::versions::insert_headers(version, response.headers_mut());
        }
        if let Some((cors, allowed)) = trace.cors.take() {
            cors.decorate(response.headers_mut(), allowed);
        }
        if let Some(cookie) = trace.waiting_room_cookie.as_deref()
            && let Ok(val) = HeaderValue::from_str(cookie)
        {
            response.headers_mut().append(header::SET_COOKIE, val);
        }
        if let Some(cookie) = trace.zero_trust_cookie.as_deref()
            && let Ok(val) = HeaderValue::from_str(cookie)
        {
            response.headers_mut().append(header::SET_COOKIE, val);
        }

        let elapsed = start.elapsed();
        let route = trace.route.as_deref().unwrap_or("none");
        let status = response.status().as_u16();
        self.metrics.record_request(route, status, elapsed);
        let client = crate::connlimit::pseudonym(peer.ip());
        let duration_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.report(
            &trace,
            &request_id,
            &method,
            peer,
            status,
            duration_us,
            &client,
        );
        if let (Some(tenant), Some(pool)) = (&trace.tenant, &trace.pool) {
            self.routing
                .app_metrics()
                .record(tenant, pool.name(), status, elapsed, unix_now());
        }
        if let Some(tenant) = &trace.tenant {
            let meter = self.routing.tenant_usage();
            meter.request(tenant, bytes_in, unix_now());
            let meter = Arc::clone(meter);
            let tenant = tenant.clone();
            response =
                response.map(|body| crate::usage::MeteredBody::new(body, meter, tenant).boxed());
        }
        // Data minimization (PLAN §5.10): the client network only, no path or query, no headers.
        tracing::info!(
            target: "opngw::access",
            request_id,
            method = %method,
            version = ?version,
            route,
            upstream = trace.target.as_deref().unwrap_or("none"),
            auth = trace.auth_method.unwrap_or("none"),
            credential = trace.credential.as_deref().unwrap_or("none"),
            client,
            status,
            duration_us,
        );
        finish_response(version, &mut response);
        let line = unfinished.finish();
        response.map(|body| crate::unfinished::LoggedBody::wrap(body, line, route, status))
    }

    /// Records a handled request for the control plane: requests per API version, security events
    /// of matched firewall rules and the traffic record (all without request content).
    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        trace: &Trace,
        request_id: &str,
        method: &http::Method,
        peer: SocketAddr,
        status: u16,
        duration_us: u64,
        client: &str,
    ) {
        let route = trace.route.as_deref().unwrap_or("none");
        self.bots.observe_status(&client_key(peer.ip()), status);
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let metered = match (&trace.version, &trace.api) {
            (Some(v), _) if !v.api.is_empty() => Some((v.api.as_str(), v.name.as_str())),
            (_, Some(api)) if !api.is_empty() => Some((api.as_str(), "")),
            _ => None,
        };
        if let (Some((api, version)), Some(tenant)) = (metered, &trace.tenant) {
            let caller = match (trace.auth_method, trace.credential.as_deref()) {
                (Some("api_key"), Some(id)) => format!("key:{id}"),
                (Some(_), Some(id)) => format!("client:{id}"),
                _ => String::new(),
            };
            self.routing
                .usage()
                .record(tenant, api, version, &caller, unix_now());
        }
        if trace
            .firewall
            .iter()
            .any(|hit| hit.action == "block" && !hit.rule.starts_with("response:"))
        {
            // Blocked clients lose reputation for the spam heuristics.
            self.spam.note(crate::connlimit::client_key(peer.ip()));
        }
        for hit in &trace.firewall {
            self.metrics.firewall_hit(&hit.rule, hit.action);
            match (&trace.tenant, &trace.region) {
                // Pinned tenants: the event stays in the region (dropped without a store).
                (Some(tenant), Some(_)) => {
                    if let Some(regional) = self.routing.regional() {
                        regional.push_event(
                            tenant,
                            opngw_core::regional::EventLine {
                                id: 0,
                                at_ms,
                                request_id: request_id.to_owned(),
                                route: route.to_owned(),
                                rule: hit.rule.to_string(),
                                action: hit.action.to_owned(),
                                location: hit.location.clone().unwrap_or_default(),
                                method: method.to_string(),
                            },
                        );
                    }
                }
                (Some(tenant), None) => {
                    self.routing
                        .events()
                        .push(opngw_proto::sync::SecurityEvent {
                            at_ms,
                            tenant: tenant.clone(),
                            route: route.to_owned(),
                            request_id: request_id.to_owned(),
                            rule: hit.rule.to_string(),
                            action: hit.action.to_owned(),
                            location: hit.location.clone().unwrap_or_default(),
                            method: method.to_string(),
                        });
                }
                (None, _) => {}
            }
            // Security event: rule and action, no request content (PLAN §5.10).
            tracing::info!(
                target: "opngw::security",
                request_id,
                tenant = trace.tenant.as_deref().unwrap_or("none"),
                route,
                rule = &*hit.rule,
                action = hit.action,
                location = hit.location.as_deref().unwrap_or("rule"),
            );
        }
        if let Some(tenant) = &trace.tenant {
            self.record_sample_and_discovery(
                trace, tenant, request_id, route, method, peer, status, at_ms,
            );
            let handled = Handled {
                request_id,
                method,
                route,
                status,
                duration_us,
                client,
                at_ms,
            };
            self.record_traffic(trace, tenant, &handled);
        }
    }

    /// Updates the in-memory traffic sampler, API discovery table, and abuse-sequence trail.
    #[allow(clippy::too_many_arguments)]
    fn record_sample_and_discovery(
        &self,
        trace: &Trace,
        tenant: &str,
        request_id: &str,
        route: &str,
        method: &http::Method,
        peer: SocketAddr,
        status: u16,
        at_ms: i64,
    ) {
        let Some(mut sample) = trace.sample.clone() else {
            return;
        };
        sample.at_ms = at_ms;
        request_id.clone_into(&mut sample.request_id);
        route.clone_into(&mut sample.route);
        self.routing.discovery().record(
            tenant,
            crate::discovery::Observation {
                host: &sample.host,
                route,
                method: method.as_str(),
                path: &sample.path,
                query: &sample.query,
                content_type: trace.request_content_type.as_deref(),
                auth_method: trace.auth_method.unwrap_or("public"),
                status,
                body_schema: trace.body_schema.clone(),
                at_ms,
            },
        );
        if self.routing.current().firewall.has_sequences(Some(tenant)) {
            let seq_client = client_key(peer.ip());
            self.sequences.record(
                tenant,
                &seq_client,
                unix_now(),
                method.as_str(),
                &sample.path,
                status,
            );
        }
        self.routing.sampler().push(tenant, sample);
    }

    /// The traffic record of a request: kept in the region for a pinned tenant (only an anonymous
    /// copy goes to the control plane for live metrics), else sent to the control plane.
    fn record_traffic(&self, trace: &Trace, tenant: &str, h: &Handled<'_>) {
        let version = trace
            .version
            .as_ref()
            .map_or_else(String::new, |v| v.name.clone());
        let regional = trace.region.is_some();
        if regional && let Some(store) = self.routing.regional() {
            store.push_traffic(
                tenant,
                opngw_core::regional::TrafficLine {
                    id: 0,
                    at_ms: h.at_ms,
                    request_id: h.request_id.to_owned(),
                    route: h.route.to_owned(),
                    version: version.clone(),
                    method: h.method.to_string(),
                    status: h.status,
                    duration_us: h.duration_us,
                    auth: trace.auth_method.unwrap_or_default().to_owned(),
                    credential: trace.credential.clone().unwrap_or_default(),
                    client: h.client.to_owned(),
                    upstream: trace.target.clone().unwrap_or_default(),
                },
            );
        }
        // Pinned tenants: only an anonymous copy for the live metrics leaves the region.
        let keep = |value: Option<String>| {
            if regional {
                String::new()
            } else {
                value.unwrap_or_default()
            }
        };
        self.routing
            .traffic()
            .push(opngw_proto::sync::TrafficRecord {
                at_ms: h.at_ms,
                tenant: tenant.to_owned(),
                route: h.route.to_owned(),
                version,
                request_id: keep(Some(h.request_id.to_owned())),
                method: h.method.to_string(),
                status: u32::from(h.status),
                duration_us: h.duration_us,
                auth: trace.auth_method.unwrap_or_default().to_owned(),
                credential: keep(trace.credential.clone()),
                client: keep(Some(h.client.to_owned())),
                upstream: keep(trace.target.clone()),
                regional,
            });
    }

    /// Region of this gateway (ADR-0042), once its node identity and the node trust are known.
    fn own_region(&self) -> Option<Arc<String>> {
        let gateways = self.routing.gateways();
        if !gateways.knows_own()
            && let Some(id) = crate::gossip::own_id(&self.routing)
        {
            gateways.set_own(&id);
        }
        gateways.own_region()
    }

    fn is_challenge_cleared(
        &self,
        active: &crate::routing::Active,
        headers: &HeaderMap,
        host: Option<&str>,
        ip: std::net::IpAddr,
    ) -> bool {
        let cookies = header_text(headers, &header::COOKIE);
        !cookies.is_empty()
            && host.is_some_and(|host| {
                crate::challenge::cleared(&cookies, &self.node_keys(active), host, ip, unix_now())
            })
    }

    /// Bot score of a request combining headers, TLS fingerprint, and bounded client behavior
    /// (M12); a claimed crawler is checked by reverse DNS (cached).
    async fn bot_signals(
        &self,
        headers: &HeaderMap,
        hello: Option<&opngw_waf::tls::ClientHello>,
        ip: std::net::IpAddr,
        path: &str,
    ) -> opngw_waf::expr::Bot<'static> {
        let ua = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let ja4 = hello.map_or("", |h| h.ja4.as_str());
        let has_cookie = headers.contains_key(header::COOKIE);
        let behavior =
            self.bots
                .observe_request(&client_key(ip), now_ms, path, ja4, ua, has_cookie);
        let score = opngw_waf::bot::score_with_behavior(headers, hello, Some(&behavior)).score;
        let claimed = opngw_waf::bot::crawler(ua);
        let verified = match claimed {
            Some(crawler) => self.crawlers.verify(ip, crawler).await.unwrap_or_default(),
            None => "",
        };
        opngw_waf::expr::Bot { score, verified }
    }

    /// Adaptive L7 `DDoS` check on the gateway tier (M12).
    fn check_ddos(
        &self,
        active: &crate::routing::Active,
        tenant: Option<&str>,
        client: &str,
        cleared: bool,
        bot_score: u8,
        trace: &mut Trace,
    ) -> Result<(), Reject> {
        let Some(config) = active.firewall.ddos(tenant) else {
            return Ok(());
        };
        let scope = tenant.unwrap_or_default();
        match self
            .ddos
            .check(scope, config, client, cleared, Some(bot_score), unix_now())
        {
            crate::ddos::DdosDecision::Allow => Ok(()),
            crate::ddos::DdosDecision::Monitor { .. } => {
                self.metrics.ddos_mitigation("gateway", "monitor");
                trace.firewall.push(crate::firewall::Hit {
                    rule: Arc::from("ddos:adaptive"),
                    action: "log",
                    location: None,
                });
                Ok(())
            }
            crate::ddos::DdosDecision::Challenge { difficulty, .. } => {
                self.metrics.ddos_mitigation("gateway", "challenge");
                trace.firewall.push(crate::firewall::Hit {
                    rule: Arc::from("ddos:adaptive"),
                    action: "challenge",
                    location: None,
                });
                Err(Reject::Challenge(difficulty))
            }
            crate::ddos::DdosDecision::Block { retry_after } => {
                self.metrics.ddos_mitigation("gateway", "block");
                trace.firewall.push(crate::firewall::Hit {
                    rule: Arc::from("ddos:adaptive"),
                    action: "block",
                    location: None,
                });
                let throttle = Throttle {
                    key: "ddos",
                    requests: config.effective_client_burst_limit(),
                    window_seconds: u32::try_from(crate::ddos::WINDOW_SECS).unwrap_or(10),
                    remaining: 0,
                    reset: retry_after,
                };
                trace.rate = Some(throttle);
                Err(Reject::TooManyRequests(throttle))
            }
        }
    }

    /// Enforces a route's waiting room for traffic peaks (M12). Returns `Some(response)` when the
    /// visitor must wait in line; otherwise stores the active pass cookie in `trace`.
    fn check_waiting_room(
        &self,
        active: &crate::routing::Active,
        route: &crate::router::Route,
        request: &Request<InboundBody>,
        host: Option<&str>,
        trace: &mut Trace,
    ) -> Option<Response<Body>> {
        let config = route.waiting_room.as_ref().filter(|w| w.enabled)?;
        let keys = self.node_keys(active);
        let cookies = header_text(request.headers(), &header::COOKIE);
        let decision = self.waiting_rooms.check(
            &self.signer,
            &keys,
            host.unwrap_or_default(),
            &route.id,
            config,
            &cookies,
            unix_now(),
        );
        match decision {
            crate::waiting_room::WaitingRoomDecision::Admit {
                set_cookie,
                active_users,
                queued_users,
            } => {
                self.metrics
                    .set_waiting_room(&route.id, active_users, queued_users);
                trace.waiting_room_cookie = Some(set_cookie);
                None
            }
            crate::waiting_room::WaitingRoomDecision::Wait {
                set_cookie,
                position,
                estimated_wait_seconds,
                refresh_seconds,
                active_users,
                queued_users,
            } => {
                self.metrics
                    .set_waiting_room(&route.id, active_users, queued_users);
                Some(waiting_room_response(
                    request,
                    config,
                    &set_cookie,
                    position,
                    estimated_wait_seconds,
                    refresh_seconds,
                ))
            }
        }
    }

    /// Rate limits, firewall rules and authentication of a routed request, in that order: address
    /// and route limits and the rules without `auth.*` run before authentication (they also slow
    /// down credential guessing), the remaining rules and the credential limit after it.
    async fn admit(
        &self,
        active: &crate::routing::Active,
        selected: &crate::router::Match<'_>,
        request: &Request<InboundBody>,
        peer: SocketAddr,
        host: Option<&str>,
        trace: &mut Trace,
    ) -> Result<(Option<Principal>, crate::firewall::Outcome), Reject> {
        let route = selected.route;
        // Without the version segment: a rule for an endpoint holds for every way to select it.
        let path = selected.path(request.uri().path());
        // Address and route limits first: they also slow down credential guessing.
        let client = client_key(peer.ip());
        self.limit(route, &[RateKey::Ip, RateKey::Route], &client, None, trace)?;
        let tenant = route.tenant.as_deref();
        trace.tenant = tenant.map(str::to_owned);
        trace.api.clone_from(&route.api);
        let mut verdict = crate::firewall::Outcome::default();
        let firewall = active.firewall.has_rules(tenant);
        let geo = match &self.geoip {
            Some(geoip) if firewall && active.firewall.needs_geo(tenant) => geoip.lookup(peer.ip()),
            _ => crate::geoip::GeoInfo::default(),
        };
        let hello = request
            .extensions()
            .get::<Arc<opngw_waf::tls::ClientHello>>()
            .cloned();
        let ddos_active = active.firewall.ddos(tenant).is_some();
        let bot = if (firewall && active.firewall.needs_bot(tenant)) || ddos_active {
            self.bot_signals(request.headers(), hello.as_deref(), peer.ip(), path)
                .await
        } else {
            opngw_waf::expr::Bot::default()
        };
        let view = |auth| opngw_waf::expr::Request {
            ip: peer.ip(),
            method: request.method().as_str(),
            host: host.unwrap_or_default(),
            path,
            version: route.version.as_ref().map_or("", |v| v.name.as_str()),
            query: request.uri().query().unwrap_or_default(),
            headers: request.headers(),
            auth,
            geo: geo.view(),
            bot,
            ja4: hello.as_ref().map_or("", |h| h.ja4.as_str()),
        };
        if tenant.is_some() {
            trace.sample = Some(build_traffic_sample(&view(None)));
        }
        if (firewall && active.firewall.has_challenges(tenant)) || ddos_active {
            verdict.cleared = self.is_challenge_cleared(active, request.headers(), host, peer.ip());
        }
        if ddos_active {
            self.check_ddos(active, tenant, &client, verdict.cleared, bot.score, trace)?;
        }
        if firewall {
            let phase = crate::firewall::Phase::BeforeAuth;
            active
                .firewall
                .evaluate(tenant, phase, &view(None), &mut verdict);
            self.firewall_checks(&mut verdict, trace)?;
        }
        // Managed ruleset on path, arguments, cookies and headers (the body follows later).
        let target = opngw_waf::managed::Target {
            path,
            query: request.uri().query().unwrap_or_default(),
            headers: request.headers(),
            body: None,
        };
        active.firewall.inspect(tenant, &target, path, &mut verdict);
        crate::firewall::inspect_crs(route.crs.as_ref(), request, &mut verdict);
        active.firewall.check_sequences(
            tenant,
            &client,
            unix_now(),
            request.method().as_str(),
            path,
            &self.sequences,
            &mut verdict,
        );
        self.firewall_checks(&mut verdict, trace)?;
        let client_cert = request.extensions().get::<Arc<crate::mtls::ClientCert>>();
        let principal = self
            .authorize(
                active,
                route,
                request.headers(),
                client_cert.map(Arc::as_ref),
                host,
                peer,
                trace,
            )
            .await?;
        attach_sample_auth(trace, principal.as_ref());
        self.admit_after_auth(
            active,
            route,
            &client,
            principal.as_ref(),
            firewall,
            &view,
            &mut verdict,
            trace,
        )?;
        Ok((principal, verdict))
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_after_auth<'a>(
        &self,
        active: &crate::routing::Active,
        route: &crate::router::Route,
        client: &str,
        principal: Option<&'a Principal>,
        firewall: bool,
        view: &impl Fn(Option<opngw_waf::expr::Auth<'a>>) -> opngw_waf::expr::Request<'a>,
        verdict: &mut crate::firewall::Outcome,
        trace: &mut Trace,
    ) -> Result<(), Reject> {
        if firewall {
            let auth = principal.map(|p| opngw_waf::expr::Auth {
                method: p.method.as_str(),
                subject: &p.subject,
                client_id: p.client_id.as_deref().unwrap_or_default(),
                key_id: p.key_id.as_deref().unwrap_or_default(),
            });
            let phase = crate::firewall::Phase::AfterAuth;
            active
                .firewall
                .evaluate(route.tenant.as_deref(), phase, &view(auth), verdict);
            self.firewall_checks(verdict, trace)?;
        }
        let credential = principal.and_then(|p| p.key_id.as_deref().or(p.client_id.as_deref()));
        self.limit(route, &[RateKey::Credential], client, credential, trace)?;
        self.quota(route, client, credential, trace)
    }

    #[allow(clippy::too_many_lines)]
    async fn forward(
        &self,
        mut request: Request<InboundBody>,
        peer: SocketAddr,
        request_id: &str,
        trace: &mut Trace,
    ) -> Result<Response<Body>, Reject> {
        let path = request.uri().path();
        if path == JWKS_PATH {
            return Ok(self.jwks());
        }
        if !is_safe_path(path) {
            return Err(Reject::BadRequest);
        }
        let raw_host = request_host(&request)?;
        let host = normalized_host(raw_host.as_ref())?;

        // Keep this router for the whole request, even if a new configuration is swapped in.
        let active = self.routing.current();
        if is_well_known(path) {
            return self
                .handle_well_known(&active, request, host.as_deref(), peer, trace)
                .await;
        }
        // URL transformations of hosts with an images resource (ADR-0131 §3).
        if let Some(image_host) =
            crate::images::wanted(self, path, request.headers(), host.as_deref())
        {
            trace.tenant = Some(image_host.tenant.clone());
            trace.route = Some(Arc::from("cdn-cgi/image"));
            let path_and_query = request
                .uri()
                .path_and_query()
                .map_or(path, http::uri::PathAndQuery::as_str)
                .to_owned();
            return Ok(crate::images::serve(
                self,
                request.method(),
                request.headers(),
                &path_and_query,
                &image_host,
                peer,
            )
            .await);
        }
        let region = self.own_region();
        let selected = select_route(
            &active,
            host.as_deref(),
            path,
            crate::versions::query_version(request.uri().query())
                .map_err(|_| Reject::BadRequest)?
                .as_deref(),
            request.headers(),
            region.as_deref().map(String::as_str),
            trace,
        )?;
        let route = selected.route;
        // The path as the route sees it, without a version segment (`/v2`).
        let path = selected.path(path).to_owned();
        strip_query(route, &mut request, &path)?;
        if let Some(preflight) = cors(route, &request, trace) {
            return Ok(preflight);
        }

        let (principal, mut verdict) = match self
            .admit(&active, &selected, &request, peer, host.as_deref(), trace)
            .await
        {
            // gRPC clients cannot solve a challenge.
            Err(Reject::Challenge(difficulty)) if !crate::upgrade::is_grpc(request.headers()) => {
                return self.challenge_page(&request, host.as_deref(), peer, difficulty);
            }
            Err(Reject::ZeroTrustLogin) => {
                return self.zero_trust_login(&active.auth, route, &request, host.as_deref());
            }
            other => other?,
        };
        let schema = validate_request(&active, route, &path, &request, &mut verdict, trace)?;
        let websocket = websocket(route, &request, trace)?;
        if !websocket
            && let Some(waiting) =
                self.check_waiting_room(&active, route, &request, host.as_deref(), trace)
        {
            return Ok(waiting);
        }
        let cache_plan = if websocket {
            None
        } else {
            match self.check_l2_cache(route, &request, host.as_deref()) {
                Ok(Some(hit)) => return Ok(hit),
                Ok(None) => None,
                Err(plan) => Some(plan),
            }
        };
        let rule_path = path.clone();
        let (mut outgoing, upgrade) = self
            .build_outgoing(
                &active.firewall,
                route,
                &rule_path,
                request,
                (websocket, raw_host, peer, request_id),
                (&mut verdict, principal.as_ref(), schema.as_ref()),
                trace,
            )
            .await?;
        if !websocket
            && !route.wasm_plugins.is_empty()
            && let Some(local) = run_wasm_request(route, host.as_deref(), peer, &mut outgoing)?
        {
            return Ok(local);
        }
        let response = match self.dispatch(route, outgoing, request_id, trace).await {
            Ok(resp) => resp,
            Err(err) => return self.stale_or_reject(cache_plan.as_deref(), err),
        };
        let response = self
            .respond(
                route,
                upgrade,
                response,
                (
                    &active.firewall,
                    &rule_path,
                    host.as_deref().unwrap_or_default(),
                ),
                trace,
            )
            .await?;
        self.finish_l2_cache(response, cache_plan).await
    }

    /// A place among the requests in flight to the pool's isolate host: at most
    /// `ISOLATE_HOST_MAX_IN_FLIGHT` over all its pools (ADR-0086 addendum 2026-12-08), beyond it
    /// 503 rather than the host running out of memory. It lasts until the response head is back.
    fn isolate_host_slot(
        &self,
        pool: &crate::pool::Pool,
        request_id: &str,
    ) -> Result<Option<crate::host_limit::Slot>, Reject> {
        let Some(host) = pool.isolate_host() else {
            return Ok(None);
        };
        let limit = opngw_core::config::ISOLATE_HOST_MAX_IN_FLIGHT;
        self.routing
            .host_limits()
            .enter(host, limit)
            .map(Some)
            .map_err(|refused| {
                self.metrics.isolate_host_refused(pool.name());
                if let Some(count) = refused.log {
                    tracing::warn!(
                        request_id,
                        pool = pool.name(),
                        isolate_host = host,
                        refused = count,
                        limit,
                        "isolate host at its limit of requests in flight; refused with 503"
                    );
                }
                Reject::IsolateHostBusy
            })
    }

    /// Signs a public bucket's request for the storage nodes with the bucket's read key
    /// (ADR-0127); without the key's secret (not fetched yet) they would refuse it.
    fn sign_public_bucket(
        &self,
        route: &crate::router::Route,
        outgoing: &mut Outgoing,
        path: &str,
    ) -> Result<(), Reject> {
        let Some(bucket) = &route.bucket else {
            return Ok(());
        };
        let secret = self
            .routing
            .secrets()
            .get(bucket.secret_id())
            .ok_or(Reject::NoHealthyTarget)?;
        outgoing.path_and_query = bucket.sign(
            &outgoing.parts.method,
            path,
            &mut outgoing.parts.headers,
            &secret,
            &crate::bucket::amz_datetime(unix_now()),
        );
        Ok(())
    }

    fn stale_or_reject(
        &self,
        plan: Option<&GatewayCachePlan>,
        err: Reject,
    ) -> Result<Response<Body>, Reject> {
        if let Some(plan) = plan
            && let Some(stale) = &plan.stale
        {
            self.metrics.cache_request("gateway", "stale");
            return Ok(stale.to_response(plan.if_none_match.as_deref(), "STALE", unix_now()));
        }
        Err(err)
    }

    /// Checks the gateway L2 tenant-isolated response cache (M13).
    fn check_l2_cache(
        &self,
        route: &crate::router::Route,
        request: &Request<InboundBody>,
        host: Option<&str>,
    ) -> Result<Option<Response<Body>>, Box<GatewayCachePlan>> {
        let Some(cfg) = route.cache.as_ref().filter(|c| c.enabled) else {
            return Ok(None);
        };
        if !crate::cache::is_request_cacheable(
            request.method(),
            request.headers(),
            route.access.public,
        ) {
            return Ok(None);
        }
        let pq = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let key = crate::cache::build_key(
            route.tenant.as_deref(),
            host,
            request.method(),
            pq,
            request.headers(),
            cfg,
        );
        let if_none_match = request
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let now = unix_now();
        match self.routing.cache().lookup(&key, now) {
            crate::cache::Lookup::Fresh(entry) => {
                self.metrics.cache_request("gateway", "hit");
                Ok(Some(entry.to_response(
                    if_none_match.as_deref(),
                    "HIT",
                    now,
                )))
            }
            crate::cache::Lookup::Stale(entry) => Err(Box::new(GatewayCachePlan {
                key,
                config: cfg.clone(),
                stale: Some(entry),
                if_none_match,
            })),
            crate::cache::Lookup::Miss => Err(Box::new(GatewayCachePlan {
                key,
                config: cfg.clone(),
                stale: None,
                if_none_match,
            })),
        }
    }

    async fn finish_l2_cache(
        &self,
        response: Response<Body>,
        plan: Option<Box<GatewayCachePlan>>,
    ) -> Result<Response<Body>, Reject> {
        let Some(plan) = plan else {
            return Ok(response);
        };
        let (mut parts, body) = response.into_parts();
        if matches!(
            parts.status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) && let Some(stale) = plan.stale
        {
            self.metrics.cache_request("gateway", "stale");
            return Ok(stale.to_response(plan.if_none_match.as_deref(), "STALE", unix_now()));
        }
        let Some(ttl) = crate::cache::response_ttl(parts.status, &parts.headers, &plan.config)
        else {
            return Ok(Response::from_parts(parts, body));
        };
        let too_big = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|len| len > plan.config.max_body_bytes);
        if too_big {
            return Ok(Response::from_parts(parts, body));
        }
        let mut collected = bytes::BytesMut::new();
        let mut frames = std::collections::VecDeque::new();
        let mut body = body;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| Reject::BadGateway)?;
            if let Some(data) = frame.data_ref() {
                if collected.len().saturating_add(data.len()) > plan.config.max_body_bytes {
                    frames.push_back(frame);
                    return Ok(Response::from_parts(
                        parts,
                        PrefixedBoxBody {
                            prefix: frames,
                            rest: body,
                        }
                        .boxed(),
                    ));
                }
                collected.extend_from_slice(data);
            }
            frames.push_back(frame);
        }
        let bytes = collected.freeze();
        self.metrics.cache_request("gateway", "miss");
        self.routing.cache().store(
            plan.key,
            parts.status,
            &parts.headers,
            bytes.clone(),
            ttl,
            plan.config.stale_while_error_seconds,
            unix_now(),
        );
        parts.headers.insert(
            crate::cache::X_OPNGW_CACHE.clone(),
            HeaderValue::from_static("MISS"),
        );
        Ok(Response::from_parts(parts, full(bytes)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_outgoing(
        &self,
        firewall: &crate::firewall::Firewall,
        route: &crate::router::Route,
        rule_path: &str,
        request: Request<InboundBody>,
        (websocket, raw_host, peer, request_id): (bool, Option<HeaderValue>, SocketAddr, &str),
        (verdict, principal, schema): (
            &mut crate::firewall::Outcome,
            Option<&Principal>,
            Option<&SchemaCheck<'_>>,
        ),
        trace: &mut Trace,
    ) -> Result<(Outgoing, crate::upgrade::Pending), Reject> {
        // Routes without a tenant come from the operator (platform routes such as the object
        // storage, standalone files) and may allow more than the node's limit; tenant routes not.
        let max_body = match (route.tenant.as_deref(), route.max_body_bytes) {
            (None, Some(route_max)) => route_max,
            (_, route_max) => self
                .limits
                .max_body_bytes
                .min(route_max.unwrap_or(u64::MAX)),
        };
        let declared = content_length(request.headers());
        if declared.is_some_and(|len| len > max_body) {
            return Err(Reject::PayloadTooLarge);
        }
        let replayable = hyper::body::Body::is_end_stream(request.body());
        let upstream_path = route.upstream_path(rule_path);
        let path_and_query = match request.uri().query() {
            Some(query) => format!("{upstream_path}?{query}"),
            None => upstream_path.into_owned(),
        };
        let (mut parts, body) = request.into_parts();
        let upgrade = self.prepare_outgoing_parts(
            &mut parts, route, websocket, raw_host, peer, request_id, verdict, principal,
        );
        let limit = usize::try_from(max_body).unwrap_or(usize::MAX);
        let checks = BodyChecks {
            firewall,
            tenant: route.tenant.as_deref(),
            path: rule_path,
            client: crate::connlimit::client_key(peer.ip()),
            spam: &self.spam,
            schema,
            leaked: self.leaked.as_deref(),
        };
        let body = waf_body(
            &checks,
            (&mut parts.headers, declared),
            (body, limit),
            verdict,
            trace,
        )
        .await?;
        let mut outgoing = Outgoing {
            parts,
            path_and_query,
            body,
            replayable,
        };
        self.sign_public_bucket(route, &mut outgoing, rule_path)?;
        Ok((outgoing, upgrade))
    }

    /// Prepares outgoing request parts: protocol version, sanitized/forwarded headers, WebSocket
    /// upgrade state, firewall-injected headers, route rewrites, and `X-Opngw-Identity`.
    #[allow(clippy::too_many_arguments)]
    fn prepare_outgoing_parts(
        &self,
        parts: &mut http::request::Parts,
        route: &crate::router::Route,
        websocket: bool,
        raw_host: Option<HeaderValue>,
        peer: SocketAddr,
        request_id: &str,
        verdict: &mut crate::firewall::Outcome,
        principal: Option<&Principal>,
    ) -> crate::upgrade::Pending {
        parts.version = if route.pool.http2() && !websocket {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        prepare_request_headers(&mut parts.headers, raw_host, peer, request_id);
        let upgrade = crate::upgrade::Pending::take(parts, websocket);
        for (name, value) in verdict.headers.drain(..) {
            parts.headers.insert(name, value);
        }
        if let Some(rewrite) = &route.rewrite {
            rewrite.request.apply(&mut parts.headers);
        }
        if let Some(principal) = principal {
            self.attach_identity(&mut parts.headers, principal, route.pool.name(), request_id);
        }
        upgrade
    }

    /// Collects browser CSP violation reports posted to `/.well-known/opngw/csp-report` (M11).
    async fn collect_csp_report(
        &self,
        active: &crate::routing::Active,
        request: Request<InboundBody>,
        host: Option<&str>,
        trace: &mut Trace,
    ) -> Result<Response<Body>, Reject> {
        if request.method() != http::Method::POST {
            return Err(Reject::BadRequest);
        }
        let tenant = active
            .router_for_host(host)
            .tenant_for_host(host)
            .ok_or(Reject::NotFound)?;
        let cfg = active
            .firewall
            .script_monitoring(Some(tenant))
            .ok_or(Reject::NotFound)?;
        trace.tenant = Some(tenant.to_owned());
        let bytes = tokio::time::timeout(
            WAF_BODY_TIMEOUT,
            Limited::new(
                request.into_body(),
                opngw_waf::scripts::MAX_REPORT_BODY_BYTES,
            )
            .collect(),
        )
        .await
        .map_err(|_| Reject::BadRequest)?
        .map_err(|_| Reject::PayloadTooLarge)?
        .to_bytes();
        let violations =
            opngw_waf::scripts::parse_csp_report(&bytes).map_err(|_| Reject::BadRequest)?;
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let unapproved = self.routing.scripts().record_csp_violations(
            tenant,
            host.unwrap_or_default(),
            &violations,
            &cfg.allowed_sources,
            at_ms,
        );
        if unapproved > 0 {
            trace.firewall.push(crate::firewall::Hit {
                rule: Arc::from("script:csp_violation"),
                action: "log",
                location: Some("csp-report".into()),
            });
        }
        let mut resp = Response::new(full(Bytes::new()));
        *resp.status_mut() = StatusCode::NO_CONTENT;
        Ok(resp)
    }

    /// The target's response for the client: hop-by-hop headers removed, response rewrites
    /// applied, optional sensitive-data inspection/masking and client-side script monitoring
    /// (M11), and a WebSocket tunnel started if the target switched protocols.
    async fn respond(
        &self,
        route: &crate::router::Route,
        upgrade: crate::upgrade::Pending,
        mut response: Response<Incoming>,
        (firewall, rule_path, host): (&crate::firewall::Firewall, &str, &str),
        trace: &mut Trace,
    ) -> Result<Response<Body>, Reject> {
        let (opened, closed) = (Arc::clone(&self.metrics), Arc::clone(&self.metrics));
        let (id, id2) = (Arc::clone(&route.id), Arc::clone(&route.id));
        // An open WebSocket keeps a sleeping component's environment awake (ADR-0085).
        let wake = route.pool.wake().then(|| {
            (
                Arc::clone(self.routing.wakes()),
                route.pool.name().to_owned(),
            )
        });
        let active: Arc<std::sync::Mutex<Option<crate::wake::InFlight>>> = Arc::default();
        let active2 = Arc::clone(&active);
        // Only a handshake the gateway forwarded may switch protocols.
        let switched = upgrade
            .finish(
                &mut response,
                move || {
                    opened.websocket(&id, 1);
                    if let Some((wakes, pool)) = wake {
                        *active
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(wakes.enter(&pool));
                    }
                },
                move || {
                    closed.websocket(&id2, -1);
                    drop(
                        active2
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take(),
                    );
                },
            )
            .ok_or(Reject::BadGateway)?;
        let (mut parts, body) = response.into_parts();
        remove_hop_by_hop(&mut parts.headers);
        if switched {
            crate::upgrade::restore_upgrade_headers(&mut parts.headers);
        }
        if let Some(rewrite) = &route.rewrite {
            rewrite.response.apply(&mut parts.headers);
        }
        if !switched && !route.wasm_plugins.is_empty() {
            match crate::wasm::run_response_headers(
                &route.wasm_plugins,
                parts.status.as_u16(),
                &mut parts.headers,
            ) {
                crate::wasm::WasmOutcome::Continue => {}
                crate::wasm::WasmOutcome::Local(local) => {
                    let mut resp = Response::new(full(local.body));
                    *resp.status_mut() = local.status;
                    for (name, val) in local.headers {
                        resp.headers_mut().append(name, val);
                    }
                    return Ok(resp);
                }
                crate::wasm::WasmOutcome::Failed { .. } => return Err(Reject::Blocked(500)),
            }
        }
        let tenant = route.tenant.as_deref();
        let script_cfg = (!switched && parts.status.is_success() && is_html_response(&parts))
            .then(|| firewall.script_monitoring(tenant))
            .flatten();
        if let Some(cfg) = script_cfg {
            let header = opngw_waf::scripts::build_report_only_header(
                &cfg.allowed_sources,
                opngw_waf::scripts::CSP_REPORT_PATH,
            );
            if let Ok(val) = HeaderValue::from_str(&header) {
                parts.headers.append(CSP_REPORT_ONLY.clone(), val);
            }
        }
        let dlp_limit = (!switched)
            .then(|| firewall.response_limit(tenant))
            .flatten();
        let script_limit = script_cfg.map(|_| opngw_core::firewall::DEFAULT_RESPONSE_MAX_BYTES);
        let max_bytes = dlp_limit.or(script_limit);
        let body = if let Some(max_bytes) = max_bytes
            && is_inspectable_response(&parts, max_bytes)
        {
            self.inspect_response_body(
                &mut parts,
                body,
                max_bytes,
                (firewall, script_cfg),
                (tenant, host, rule_path),
                trace,
            )
            .await?
        } else {
            body.map_err(BoxError::from).boxed()
        };
        Ok(Response::from_parts(parts, body))
    }

    async fn inspect_response_body(
        &self,
        parts: &mut http::response::Parts,
        body: Incoming,
        max_bytes: usize,
        (firewall, script_cfg): (
            &crate::firewall::Firewall,
            Option<&opngw_core::firewall::ScriptMonitoringConfig>,
        ),
        (tenant, host, rule_path): (Option<&str>, &str, &str),
        trace: &mut Trace,
    ) -> Result<Body, Reject> {
        let bytes = match read_bounded_response(body, max_bytes).await? {
            BoundedResponse::Complete(bytes) => bytes,
            BoundedResponse::Overflow(stream) => return Ok(stream),
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Ok(full(bytes));
        };
        if let (Some(tenant), Some(cfg)) = (tenant, script_cfg) {
            let scripts = opngw_waf::scripts::extract_html_scripts(text);
            let at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            if self.routing.scripts().record_html_scripts(
                tenant,
                host,
                rule_path,
                &scripts,
                &cfg.allowed_sources,
                at_ms,
            ) > 0
            {
                trace.firewall.push(crate::firewall::Hit {
                    rule: Arc::from("script:unapproved"),
                    action: "log",
                    location: Some("html".into()),
                });
            }
        }
        match firewall.inspect_response(tenant, rule_path, text, &mut trace.firewall) {
            Some(crate::firewall::ResponseVerdict::Block) => Err(Reject::Blocked(502)),
            Some(crate::firewall::ResponseVerdict::Mask(masked)) => {
                let masked_bytes = Bytes::from(masked);
                parts.headers.remove(header::TRANSFER_ENCODING);
                parts.headers.remove(header::ETAG);
                if let Ok(len) = HeaderValue::from_str(&masked_bytes.len().to_string()) {
                    parts.headers.insert(header::CONTENT_LENGTH, len);
                }
                Ok(full(masked_bytes))
            }
            Some(crate::firewall::ResponseVerdict::Monitor) | None => Ok(full(bytes)),
        }
    }

    /// Waits until the sleeping component of `pool` has started (ADR-0085).
    async fn hold(&self, pool: &Arc<crate::pool::Pool>) -> Result<Arc<crate::pool::Pool>, Reject> {
        let started = Instant::now();
        let name = pool.name();
        let result = self
            .routing
            .wakes()
            .hold(name, crate::wake::HOLD, || self.routing.pool(name))
            .await;
        let outcome = match &result {
            Ok(_) => "ready",
            Err(crate::wake::HoldError::Timeout) => "timeout",
            Err(crate::wake::HoldError::Full) => "full",
        };
        self.metrics.cold_start(name, outcome, started.elapsed());
        result.map_err(Reject::ColdStart)
    }

    /// Sends the request to the route's targets: within the route timeout, with the route's
    /// retries (each preferring another target) and feeding the pool's circuit breaker.
    async fn dispatch(
        &self,
        route: &crate::router::Route,
        outgoing: Outgoing,
        request_id: &str,
        trace: &mut Trace,
    ) -> Result<Response<Incoming>, Reject> {
        let Outgoing {
            parts,
            path_and_query,
            body,
            replayable,
        } = outgoing;
        // A sleeping component: hold the request while it starts (ADR-0085).
        let pool = if route.pool.wake() && route.pool.targets().is_empty() {
            self.hold(&route.pool).await?
        } else {
            Arc::clone(&route.pool)
        };
        let _active = pool.wake().then(|| self.routing.wakes().enter(pool.name()));
        let _slot = self.isolate_host_slot(&pool, request_id)?;
        let deadline = Instant::now()
            + route
                .timeout
                .unwrap_or_else(|| self.limits.request_timeout());
        let retries = route.retries.as_ref().filter(|_| replayable);
        let idempotent = is_idempotent(&parts.method);
        let attempts = 1 + retries.map_or(0, |r| r.attempts);
        let mut body = Some(body);
        let mut tried: Vec<Arc<crate::pool::Target>> = Vec::new();
        let mut outcome = Err(Reject::NoHealthyTarget);
        for attempt in 0..attempts {
            if attempt > 0 {
                let backoff = RETRY_BACKOFF * 2u32.pow(attempt - 1);
                if deadline.saturating_duration_since(Instant::now()) <= backoff {
                    break;
                }
                tokio::time::sleep(backoff).await;
            }
            let Some(target) = pool.pick_except(&tried).map(Arc::clone) else {
                break;
            };
            if attempt > 0 {
                self.metrics.retry(&route.id);
            }
            trace.target = Some(target.address().to_owned());
            let mut attempt_parts = parts.clone();
            attempt_parts.uri = Uri::builder()
                .scheme(if pool.tls() { "https" } else { "http" })
                .authority(target.address())
                .path_and_query(path_and_query.as_str())
                .build()
                .map_err(|_| Reject::BadGateway)?;
            let request = Request::from_parts(
                attempt_parts,
                body.take().unwrap_or_else(|| full(Bytes::new())),
            );
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout = retries
                .and_then(|r| r.per_try_timeout_ms)
                .map_or(remaining, |ms| Duration::from_millis(ms).min(remaining));
            // WebSocket handshakes use HTTP/1.1 even with HTTP/2 pools.
            let http2 = pool.http2() && request.version() == Version::HTTP_2;
            let (ok, retry, result) = match self
                .send((pool.tls(), http2, pool.tls_name()), request, timeout)
                .await?
            {
                Ok(Ok(response)) => {
                    let status = response.status().as_u16();
                    let retry = idempotent && retries.is_some_and(|r| r.on.contains(&status));
                    (!matches!(status, 502..=504), retry, Ok(response))
                }
                Ok(Err(err)) if caused_by::<LengthLimitError>(&err) => {
                    return Err(Reject::PayloadTooLarge);
                }
                Ok(Err(err)) => {
                    tracing::warn!(request_id, upstream = target.address(), error = %err, "upstream request failed");
                    // A failed connection never reached the target: safe for every method.
                    let retry = retries.is_some() && (err.is_connect() || idempotent);
                    (false, retry, Err(Reject::BadGateway))
                }
                Err(_) => (
                    false,
                    retries.is_some() && idempotent,
                    Err(Reject::GatewayTimeout),
                ),
            };
            self.record_outcome(&pool, &target, ok);
            tried.push(target);
            outcome = result;
            if !retry {
                break;
            }
        }
        outcome
    }

    /// Feeds the circuit breaker and reports circuit changes (a closed circuit starts the slow
    /// start).
    fn record_outcome(&self, pool: &crate::pool::Pool, target: &crate::pool::Target, ok: bool) {
        let Some(change) = pool.record(target, ok) else {
            return;
        };
        let open = change == crate::pool::Circuit::Opened;
        self.metrics
            .set_circuit_open(pool.name(), target.address(), open);
        tracing::warn!(
            pool = pool.name(),
            upstream = target.address(),
            state = if open { "open" } else { "closed" },
            "circuit changed"
        );
    }
}

/// CORS of a route (ADR-0030): answers a preflight itself (before authentication, a preflight
/// carries no credentials) and remembers an allowed origin for the response headers.
fn cors(
    route: &crate::router::Route,
    request: &Request<InboundBody>,
    trace: &mut Trace,
) -> Option<Response<Body>> {
    let cors = match &route.cors {
        Some(cors) => cors,
        // The S3 endpoint: the rule of the bucket named by the path (`/<bucket>/<key>`).
        None if !route.bucket_cors.is_empty() => {
            let bucket = request.uri().path().trim_start_matches('/');
            let bucket = bucket.split('/').next().unwrap_or_default();
            route.bucket_cors.get(bucket)?
        }
        None => return None,
    };
    if crate::transform::is_preflight(request.method(), request.headers()) {
        return Some(cors.preflight(request.headers()));
    }
    let origin = request.headers().get(header::ORIGIN)?;
    trace.cors = cors
        .allow(origin)
        .map(|allowed| (Arc::clone(cors), allowed));
    None
}

/// Whether the request is a WebSocket handshake the route forwards. Browsers send a handshake
/// from any page without a preflight: with CORS, only allowed origins may connect (cross-site
/// WebSocket hijacking).
fn websocket(
    route: &crate::router::Route,
    request: &Request<InboundBody>,
    trace: &Trace,
) -> Result<bool, Reject> {
    let websocket = route.websockets && crate::upgrade::is_websocket(request);
    if websocket
        && route.cors.is_some()
        && request.headers().contains_key(header::ORIGIN)
        && trace.cors.is_none()
    {
        return Err(Reject::Blocked(403));
    }
    Ok(websocket)
}

/// Runs a route's `proxy-wasm` request-headers plugins; returns `Some(response)` on local short-circuit.
fn run_wasm_request(
    route: &crate::router::Route,
    host: Option<&str>,
    peer: SocketAddr,
    outgoing: &mut Outgoing,
) -> Result<Option<Response<Body>>, Reject> {
    let meta = crate::wasm::RequestMeta {
        method: outgoing.parts.method.as_str(),
        path: &outgoing.path_and_query,
        host: host.unwrap_or_default(),
        peer: &peer.ip().to_string(),
    };
    match crate::wasm::run_request_headers(&route.wasm_plugins, &meta, &mut outgoing.parts.headers)
    {
        crate::wasm::WasmOutcome::Continue => Ok(None),
        crate::wasm::WasmOutcome::Local(local) => Ok(Some(wasm_local_response(local))),
        crate::wasm::WasmOutcome::Failed { .. } => Err(Reject::Blocked(500)),
    }
}

fn wasm_local_response(local: crate::wasm::LocalResponse) -> Response<Body> {
    let mut resp = Response::new(full(local.body));
    *resp.status_mut() = local.status;
    for (name, val) in local.headers {
        resp.headers_mut().append(name, val);
    }
    resp
}

/// Extracts a non-API-key Bearer JWT from `Authorization` for Zero Trust IAP.
fn is_well_known(path: &str) -> bool {
    matches!(
        path,
        crate::challenge::CHALLENGE_PATH
            | opngw_waf::scripts::CSP_REPORT_PATH
            | crate::zero_trust::SESSION_PATH
            | crate::zero_trust::LOGOUT_PATH
            | crate::zero_trust::CALLBACK_PATH
    )
}

fn bearer_jwt(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.starts_with(crate::auth::API_KEY_PREFIX) {
        return None;
    }
    Some(token)
}

/// The end of a Zero Trust sign-in: the session cookie, the flow cookie removed, back to `to`.
fn signed_in(session: &str, ttl_seconds: u32, to: &str) -> Response<Body> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = StatusCode::SEE_OTHER;
    let headers = response.headers_mut();
    if let Ok(location) = HeaderValue::from_str(crate::challenge::return_path(to)) {
        headers.insert(header::LOCATION, location);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    for cookie in [
        crate::zero_trust::set_cookie(session, ttl_seconds),
        crate::zero_trust::clear_flow_cookie(),
    ] {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    response
}

/// `GET /.well-known/opngw/zt/logout`: clears `opngw_zt` and redirects to `to` (or `/`).
fn zero_trust_logout(request: &Request<InboundBody>) -> Response<Body> {
    let to = request
        .uri()
        .query()
        .and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "to")
                .map(|(_, v)| v.into_owned())
        })
        .unwrap_or_else(|| "/".to_owned());
    let mut resp = Response::new(full(Bytes::new()));
    *resp.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(loc) = HeaderValue::from_str(crate::challenge::return_path(&to)) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(cookie) = HeaderValue::from_str(&crate::zero_trust::clear_cookie()) {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

/// A request ready for the targets of a route.
struct Outgoing {
    parts: http::request::Parts,
    path_and_query: String,
    body: Body,
    /// Without a body: may be sent again.
    replayable: bool,
}

/// Wait before the first retry; doubles with every further one.
const RETRY_BACKOFF: Duration = Duration::from_millis(25);

/// Methods that may be repeated without changing the result (RFC 9110 §9.2.2).
fn is_idempotent(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::OPTIONS
            | http::Method::TRACE
            | http::Method::PUT
            | http::Method::DELETE
    )
}

/// Bodies up to this size are buffered for the managed ruleset (larger ones are forwarded as a
/// stream without body inspection).
const WAF_BODY_LIMIT: usize = 128 * 1024;
/// Time to receive a buffered body.
const WAF_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
enum BodyKind {
    Form,
    Json,
}

/// Form and JSON bodies with a declared length the WAF may buffer.
fn body_kind(headers: &HeaderMap, declared: Option<u64>) -> Option<BodyKind> {
    let length = declared?;
    if length == 0 || length > WAF_BODY_LIMIT as u64 {
        return None;
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .to_ascii_lowercase();
    let mime = content_type.split(';').next().unwrap_or_default().trim();
    if mime == "application/x-www-form-urlencoded" {
        Some(BodyKind::Form)
    } else if mime == "application/json" || mime.ends_with("+json") {
        Some(BodyKind::Json)
    } else {
        None
    }
}

/// The body to forward: form and JSON bodies the managed ruleset wants to see are buffered and
/// inspected first, all others are streamed with the size limit.
async fn waf_body(
    checks: &BodyChecks<'_>,
    (headers, declared): (&mut HeaderMap, Option<u64>),
    (body, limit): (InboundBody, usize),
    verdict: &mut crate::firewall::Outcome,
    trace: &mut Trace,
) -> Result<Body, Reject> {
    let BodyChecks {
        firewall,
        tenant,
        path,
        client,
        spam,
        schema,
        leaked,
    } = *checks;
    let leaked_cfg = leaked.and_then(|_| firewall.leaked_credentials(tenant, path));
    let basic_leaked =
        check_leaked_header(leaked, leaked_cfg, firewall, tenant, path, headers, verdict);
    if basic_leaked {
        firewall_verdict(verdict, trace)?;
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(ct) = &content_type {
        let mime = ct.split(';').next().unwrap_or_default().trim();
        if !mime.is_empty() {
            trace.request_content_type = Some(mime.to_ascii_lowercase());
        }
    }
    let wants_schema = schema.filter(|s| s.matched.wants_body());
    // Streamed JSON bodies of validated routes are read too (up to the inspection limit), so a
    // missing Content-Length does not skip the schema.
    let streamed_json = wants_schema.is_some()
        && declared.is_none()
        && headers.contains_key(header::TRANSFER_ENCODING)
        && content_type
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains("json"));
    let Some(kind) = body_kind(headers, declared)
        .or_else(|| streamed_json.then_some(BodyKind::Json))
        .filter(|_| {
            firewall.inspects(tenant, verdict) || wants_schema.is_some() || leaked_cfg.is_some()
        })
    else {
        if let Some(s) = wants_schema {
            // Not read: empty, or too large / not JSON – then only its content type is checked.
            let empty = declared == Some(0)
                || (declared.is_none() && !headers.contains_key(header::TRANSFER_ENCODING));
            let violations = if empty {
                s.spec.check_body(&s.matched, content_type.as_deref(), b"")
            } else {
                s.spec
                    .check_content_type(&s.matched, content_type.as_deref())
            };
            schema_hits(violations, s.mode, verdict);
            firewall_verdict(verdict, trace)?;
        }
        return Ok(Limited::new(body, limit).boxed());
    };
    let bytes = tokio::time::timeout(
        WAF_BODY_TIMEOUT,
        Limited::new(body, WAF_BODY_LIMIT).collect(),
    )
    .await
    .map_err(|_| Reject::BadRequest)?
    .map_err(|_| Reject::PayloadTooLarge)?
    .to_bytes();
    let form = String::from_utf8_lossy(&bytes);
    let empty = HeaderMap::new();
    let parsed = match kind {
        BodyKind::Form => opngw_waf::managed::Body::Form(&form),
        BodyKind::Json => {
            trace.body_schema = opngw_waf::discovery::LearnedSchema::from_json_bytes(&bytes);
            opngw_waf::managed::Body::Json(&bytes)
        }
    };
    let target = opngw_waf::managed::Target {
        path: "",
        query: "",
        headers: &empty,
        body: Some(parsed),
    };
    firewall.inspect(tenant, &target, path, verdict);
    if let Some(s) = wants_schema {
        schema_hits(
            s.spec
                .check_body(&s.matched, content_type.as_deref(), &bytes),
            s.mode,
            verdict,
        );
    }
    if let Some(config) = firewall.spam(tenant, verdict) {
        let tenant_key = tenant.unwrap_or_default();
        let findings = spam.check(&config, (tenant_key, path, client), &parsed, &bytes);
        firewall.report(tenant, findings, path, verdict);
    }
    if !basic_leaked
        && let (Some(store), Some(cfg)) = (leaked, leaked_cfg)
        && let Some(loc) = store.check_body(&parsed, &cfg.fields)
    {
        record_leaked_hit(firewall, tenant, loc, path, headers, verdict);
    }
    firewall_verdict(verdict, trace)?;
    Ok(full(bytes))
}

fn record_leaked_hit(
    firewall: &crate::firewall::Firewall,
    tenant: Option<&str>,
    location: String,
    path: &str,
    headers: &mut HeaderMap,
    verdict: &mut crate::firewall::Outcome,
) {
    if firewall.report_leaked_credential(tenant, location, path, verdict) {
        headers.insert(
            X_OPNGW_LEAKED_CREDENTIAL.clone(),
            HeaderValue::from_static("1"),
        );
    }
}

fn check_leaked_header(
    leaked: Option<&crate::leaked::LeakedStore>,
    cfg: Option<&opngw_core::firewall::LeakedCredentialsConfig>,
    firewall: &crate::firewall::Firewall,
    tenant: Option<&str>,
    path: &str,
    headers: &mut HeaderMap,
    verdict: &mut crate::firewall::Outcome,
) -> bool {
    let (Some(store), Some(_)) = (leaked, cfg) else {
        return false;
    };
    let Some(loc) = check_leaked_basic(store, headers) else {
        return false;
    };
    record_leaked_hit(firewall, tenant, loc.to_owned(), path, headers, verdict);
    true
}

fn check_leaked_basic(
    store: &crate::leaked::LeakedStore,
    headers: &HeaderMap,
) -> Option<&'static str> {
    use base64::Engine as _;
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = std::str::from_utf8(&decoded).ok()?;
    store.check_basic_password(text)
}

/// The declared body length, if valid.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// Whether an upstream response should be buffered for sensitive-data inspection: textual,
/// uncompressed, non-empty status, and within the configured byte budget.
fn is_inspectable_response(parts: &http::response::Parts, max_bytes: usize) -> bool {
    if matches!(parts.status.as_u16(), 100..=199 | 204 | 304) {
        return false;
    }
    if let Some(enc) = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        && !enc.trim().eq_ignore_ascii_case("identity")
    {
        return false;
    }
    if content_length(&parts.headers).is_some_and(|len| len == 0 || len > max_bytes as u64) {
        return false;
    }
    let Some(ct) = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/xml"
        || mime.ends_with("+xml")
        || mime == "application/javascript"
        || mime == "application/x-www-form-urlencoded"
}

struct PrefixedBody {
    first: Option<Bytes>,
    second: Option<Bytes>,
    rest: Incoming,
}

impl hyper::body::Body for PrefixedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(chunk) = self.first.take()
            && !chunk.is_empty()
        {
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))));
        }
        if let Some(chunk) = self.second.take()
            && !chunk.is_empty()
        {
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))));
        }
        std::pin::Pin::new(&mut self.rest)
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(BoxError::from)))
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.second.is_none() && self.rest.is_end_stream()
    }
}

enum BoundedResponse {
    Complete(Bytes),
    Overflow(Body),
}

async fn read_bounded_response(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<BoundedResponse, Reject> {
    let mut buf = bytes::BytesMut::new();
    let deadline = tokio::time::Instant::now() + WAF_BODY_TIMEOUT;
    loop {
        let next = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| Reject::GatewayTimeout)?;
        let Some(frame) = next else {
            return Ok(BoundedResponse::Complete(buf.freeze()));
        };
        let frame = frame.map_err(|_| Reject::BadGateway)?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Ok(BoundedResponse::Overflow(
                    PrefixedBody {
                        first: Some(buf.freeze()),
                        second: Some(data),
                        rest: body,
                    }
                    .boxed(),
                ));
            }
            buf.extend_from_slice(&data);
        }
    }
}

fn is_html_response(parts: &http::response::Parts) -> bool {
    parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let mime = ct
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            mime == "text/html" || mime == "application/xhtml+xml"
        })
}

/// What the body phase checks.
#[derive(Clone, Copy)]
struct BodyChecks<'a> {
    firewall: &'a crate::firewall::Firewall,
    tenant: Option<&'a str>,
    path: &'a str,
    client: std::net::IpAddr,
    spam: &'a crate::spam::Spam,
    schema: Option<&'a SchemaCheck<'a>>,
    leaked: Option<&'a crate::leaked::LeakedStore>,
}

/// Request validation against the route's OpenAPI document, after the first step.
struct SchemaCheck<'a> {
    spec: &'a opngw_waf::openapi::Spec,
    mode: opngw_core::firewall::WafMode,
    matched: opngw_waf::openapi::Matched<'a>,
}

/// The route for a request (ADR-0028): version from the path, the `api-version` query or the
/// `Api-Version` header, otherwise the default route; retired versions answer 410. A route pinned
/// to another data region than `own_region` answers 421 and is not recorded (ADR-0042).
fn select_route<'a>(
    active: &'a crate::routing::Active,
    host: Option<&str>,
    path: &str,
    query_version: Option<&str>,
    headers: &HeaderMap,
    own_region: Option<&str>,
    trace: &mut Trace,
) -> Result<crate::router::Match<'a>, Reject> {
    let header_version = headers
        .get(&crate::versions::API_VERSION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if query_version.is_some_and(|query| header_version.is_some_and(|header| query != header)) {
        return Err(Reject::BadRequest);
    }
    let requested = query_version.or(header_version);
    let selected = active
        .router_for_host(host)
        .select(host, path, requested)
        .ok_or(Reject::NotFound)?;
    if query_version.is_some_and(|name| {
        selected
            .route
            .version
            .as_ref()
            .is_none_or(|version| version.name != name)
    }) {
        return Err(Reject::NotFound);
    }
    let route = selected.route;
    // Fails closed: a gateway that does not know its region serves no pinned tenant.
    if let Some(region) = &route.region
        && own_region != Some(region.as_str())
    {
        return Err(Reject::Misdirected);
    }
    trace.route = Some(Arc::clone(&route.id));
    trace.pool = Some(Arc::clone(&route.pool));
    trace.version.clone_from(&route.version);
    trace.tenant.clone_from(&route.tenant);
    trace.region.clone_from(&route.region);
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    if route.version.as_ref().is_some_and(|v| v.is_retired(now)) {
        return Err(Reject::Gone);
    }
    Ok(selected)
}

fn strip_api_version_query(request: &mut Request<InboundBody>) -> Result<(), Reject> {
    let Some(query) = request.uri().query() else {
        return Ok(());
    };
    if crate::versions::query_version(Some(query))
        .map_err(|_| Reject::BadRequest)?
        .is_none()
    {
        return Ok(());
    }
    let Some(query) = crate::versions::forwarded_query(Some(query)) else {
        let path = request.uri().path().to_owned();
        *request.uri_mut() = path.parse().map_err(|_| Reject::BadRequest)?;
        return Ok(());
    };
    if request
        .uri()
        .query()
        .is_some_and(|old_query| old_query != query)
    {
        let path = request.uri().path().to_owned();
        *request.uri_mut() = format!("{path}?{query}")
            .parse()
            .map_err(|_| Reject::BadRequest)?;
    }
    Ok(())
}

/// Removes the API version from the query; on a public bucket's route answers what the bucket
/// does not serve and drops the whole query, so neither the cache nor the storage nodes see S3
/// sub-resources (ADR-0127).
fn strip_query(
    route: &crate::router::Route,
    request: &mut Request<InboundBody>,
    path: &str,
) -> Result<(), Reject> {
    strip_api_version_query(request)?;
    public_bucket_request(route, request, path)
}

fn public_bucket_request(
    route: &crate::router::Route,
    request: &mut Request<InboundBody>,
    path: &str,
) -> Result<(), Reject> {
    let Some(bucket) = &route.bucket else {
        return Ok(());
    };
    // A CORS preflight is answered by the route's CORS (the bucket policy's rule).
    if route.cors.is_some() && crate::transform::is_preflight(request.method(), request.headers()) {
        return Ok(());
    }
    let ja4 = request
        .extensions()
        .get::<Arc<opngw_waf::tls::ClientHello>>()
        .map(|hello| hello.ja4.as_str());
    bucket
        .admit(request.method(), path, ja4)
        .map_err(Reject::Bucket)?;
    if request.uri().query().is_some() {
        let path = request.uri().path().to_owned();
        *request.uri_mut() = path.parse().map_err(|_| Reject::BadRequest)?;
    }
    Ok(())
}

/// Checks path, method, parameters and headers against the route's OpenAPI document (the path
/// as the API sees it, after a stripped prefix).
fn validate_request<'a>(
    active: &'a crate::routing::Active,
    route: &crate::router::Route,
    path: &str,
    request: &Request<InboundBody>,
    verdict: &mut crate::firewall::Outcome,
    trace: &mut Trace,
) -> Result<Option<SchemaCheck<'a>>, Reject> {
    let Some((spec, mode)) = route.schema.as_ref().and_then(|id| active.schemas.get(id)) else {
        return Ok(None);
    };
    let upstream_path = route.upstream_path(path);
    let matched = spec.check(&opngw_waf::openapi::Request {
        method: request.method().as_str(),
        path: &upstream_path,
        version: route.version.as_ref().map(|v| v.name.as_str()),
        query: request.uri().query().unwrap_or_default(),
        headers: request.headers(),
    });
    schema_hits(matched.violations.clone(), *mode, verdict);
    firewall_verdict(verdict, trace)?;
    Ok(Some(SchemaCheck {
        spec,
        mode: *mode,
        matched,
    }))
}

/// Violations of the OpenAPI document become hits (`schema:<check>`); block mode answers 400.
fn schema_hits(
    violations: Vec<opngw_waf::openapi::Violation>,
    mode: opngw_core::firewall::WafMode,
    verdict: &mut crate::firewall::Outcome,
) {
    let block = mode == opngw_core::firewall::WafMode::Block;
    for violation in violations {
        verdict.hits.push(crate::firewall::Hit {
            rule: Arc::from(format!("schema:{}", violation.check)),
            action: if block { "block" } else { "log" },
            location: Some(violation.location),
        });
        if block && verdict.block.is_none() {
            verdict.block = Some(400);
        }
    }
}

/// Moves new firewall hits into the trace; a `block` ends the request.
struct GatewayCachePlan {
    key: crate::cache::CacheKey,
    config: opngw_core::config::CacheConfig,
    stale: Option<crate::cache::CachedEntry>,
    if_none_match: Option<String>,
}

struct PrefixedBoxBody {
    prefix: std::collections::VecDeque<hyper::body::Frame<Bytes>>,
    rest: Body,
}

impl hyper::body::Body for PrefixedBoxBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return std::task::Poll::Ready(Some(Ok(frame)));
        }
        std::pin::Pin::new(&mut self.rest).poll_frame(cx)
    }
}

fn waiting_room_response(
    request: &Request<InboundBody>,
    config: &opngw_core::config::WaitingRoomConfig,
    set_cookie: &str,
    position: u32,
    estimated_wait_seconds: u32,
    refresh_seconds: u32,
) -> Response<Body> {
    let html = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let mut response = if html
        && matches!(*request.method(), http::Method::GET | http::Method::HEAD)
    {
        let (body, nonce) =
            crate::waiting_room::page(config, position, estimated_wait_seconds, refresh_seconds);
        let mut resp = Response::new(full(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        if let Ok(policy) = HeaderValue::from_str(&crate::waiting_room::policy(&nonce)) {
            resp.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        resp
    } else {
        let body = serde_json::json!({
            "error": "waiting_room",
            "position": position,
            "estimated_wait_seconds": estimated_wait_seconds,
            "retry_after": refresh_seconds,
        })
        .to_string();
        let mut resp = Response::new(full(body));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    };
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::RETRY_AFTER, HeaderValue::from(refresh_seconds));
    if let Ok(cookie) = HeaderValue::from_str(set_cookie) {
        headers.append(header::SET_COOKIE, cookie);
    }
    response
}

fn firewall_verdict(
    verdict: &mut crate::firewall::Outcome,
    trace: &mut Trace,
) -> Result<(), Reject> {
    trace.firewall.append(&mut verdict.hits);
    match verdict.block {
        Some(status) => Err(Reject::Blocked(status)),
        None if verdict.challenge => Err(Reject::Challenge(crate::challenge::DIFFICULTY)),
        None => Ok(()),
    }
}

/// Host of the request: the `:authority` (HTTP/2 and HTTP/3) or the `Host` header (HTTP/1.1).
fn request_host(request: &Request<InboundBody>) -> Result<Option<HeaderValue>, Reject> {
    if let Some(authority) = request.uri().authority() {
        return HeaderValue::from_str(authority.as_str())
            .map(Some)
            .map_err(|_| Reject::BadRequest);
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        // Several Host headers are a request smuggling indicator (RFC 9112 §3.2).
        (Some(_), Some(_)) => Err(Reject::BadRequest),
        (host, _) => Ok(host.cloned()),
    }
}

fn prepare_request_headers(
    headers: &mut HeaderMap,
    host: Option<HeaderValue>,
    peer: SocketAddr,
    request_id: &str,
) {
    let trailers = crate::upgrade::accepts_trailers(headers);
    remove_hop_by_hop(headers);
    headers.remove(header::UPGRADE);
    // The only `TE` value allowed with HTTP/2; gRPC targets expect it (RFC 9113 §8.2.2).
    if trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    strip_gateway_cookies(headers);
    let reserved: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(RESERVED_PREFIX))
        .cloned()
        .collect();
    for name in reserved {
        headers.remove(name);
    }

    // The gateway is the first trusted hop in M1: client-supplied forwarding headers are replaced.
    // Trusted proxies (opngw-edge) follow in M6.
    if let Ok(ip) = HeaderValue::from_str(&peer.ip().to_string()) {
        headers.insert(X_FORWARDED_FOR.clone(), ip);
    }
    headers.insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("https"));
    headers.remove(header::FORWARDED);
    match host {
        Some(host) => {
            headers.insert(X_FORWARDED_HOST.clone(), host.clone());
            headers.insert(header::HOST, host);
        }
        None => {
            headers.remove(&X_FORWARDED_HOST);
        }
    }
    if let Ok(id) = HeaderValue::from_str(request_id) {
        headers.insert(X_REQUEST_ID.clone(), id);
    }
}

/// Headers that HTTP/2 and HTTP/3 forbid in a response (RFC 9113 §8.2.2, RFC 9114 §4.2): a
/// client resets the stream with `PROTOCOL_ERROR` when one arrives.
const CONNECTION_SPECIFIC: [HeaderName; 6] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TE,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// The last step of every response, whatever produced it (a target, a plugin, a challenge, a
/// local error): no connection-specific header goes out over HTTP/2 or HTTP/3, and a 204 or 304
/// carries no content (RFC 9110 §15.3.5, §15.4.5), a 204 not even a Content-Length. A client
/// that is strict about either resets the stream instead of reading the answer.
pub(crate) fn finish_response(version: http::Version, response: &mut Response<Body>) {
    if version >= http::Version::HTTP_2 {
        let headers = response.headers_mut();
        for name in &CONNECTION_SPECIFIC {
            headers.remove(name);
        }
    }
    let status = response.status();
    if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        if status == StatusCode::NO_CONTENT {
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        *response.body_mut() = full(Bytes::new());
    }
}

pub(crate) fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in listed.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
}

fn caused_by<E: std::error::Error + 'static>(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(e) = current {
        if e.is::<E>() {
            return true;
        }
        current = e.source();
    }
    false
}

/// All values of a header joined with `; ` (cookies may come in several header lines).
fn header_text(headers: &HeaderMap, name: &HeaderName) -> String {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Removes the gateway's own cookies (challenge clearance) from the request to the target.
fn strip_gateway_cookies(headers: &mut HeaderMap) {
    let prefix = opngw_waf::managed::GATEWAY_COOKIE_PREFIX;
    let cookies = header_text(headers, &header::COOKIE);
    if !cookies.contains(prefix) {
        return;
    }
    let kept: Vec<&str> = cookies
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && !pair.starts_with(prefix))
        .collect();
    headers.remove(header::COOKIE);
    if let Ok(value) = HeaderValue::from_str(&kept.join("; "))
        && !kept.is_empty()
    {
        headers.insert(header::COOKIE, value);
    }
}

/// Host name of the request (lower case, without port), validated.
fn normalized_host(raw: Option<&HeaderValue>) -> Result<Option<String>, Reject> {
    raw.map(|h| {
        h.to_str()
            .ok()
            .and_then(normalize_request_host)
            .ok_or(Reject::BadRequest)
    })
    .transpose()
}

fn attach_sample_auth(trace: &mut Trace, principal: Option<&Principal>) {
    if let (Some(sample), Some(p)) = (trace.sample.as_mut(), principal) {
        p.method.as_str().clone_into(&mut sample.auth_method);
        if let Some(client_id) = &p.client_id {
            sample.auth_client_id.clone_from(client_id);
        }
        if let Some(key_id) = &p.key_id {
            sample.auth_key_id.clone_from(key_id);
        }
    }
}

/// Captures a GDPR-minimized traffic sample from an incoming request view for rule simulation.
fn build_traffic_sample(req: &opngw_waf::expr::Request<'_>) -> opngw_core::regional::TrafficSample {
    let client_ip = crate::connlimit::pseudonym(req.ip)
        .split('/')
        .next()
        .unwrap_or("0.0.0.0")
        .to_owned();
    let headers = opngw_waf::simulate::sanitize_headers(
        req.headers
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s))),
    );
    opngw_core::regional::TrafficSample {
        at_ms: 0,
        request_id: String::new(),
        route: String::new(),
        version: req.version.to_owned(),
        method: req.method.to_owned(),
        host: opngw_waf::simulate::truncate_utf8(req.host, opngw_waf::simulate::MAX_FIELD_BYTES),
        path: opngw_waf::simulate::truncate_utf8(req.path, opngw_waf::simulate::MAX_FIELD_BYTES),
        query: opngw_waf::simulate::truncate_utf8(req.query, opngw_waf::simulate::MAX_FIELD_BYTES),
        headers,
        client_ip,
        auth_method: String::new(),
        auth_client_id: String::new(),
        auth_key_id: String::new(),
        country: req.geo.country.to_owned(),
        asn: req.geo.asn,
        as_org: req.geo.as_org.to_owned(),
        bot_score: req.bot.score,
        bot_verified: req.bot.verified.to_owned(),
        ja4: req.ja4.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_cookies_do_not_reach_the_target() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; opngw_clearance=x.y.z"),
        );
        headers.append(header::COOKIE, HeaderValue::from_static("b=2"));
        strip_gateway_cookies(&mut headers);
        assert_eq!(headers[header::COOKIE], "a=1; b=2");
        let mut only = HeaderMap::new();
        only.insert(
            header::COOKIE,
            HeaderValue::from_static("opngw_clearance=x"),
        );
        strip_gateway_cookies(&mut only);
        assert!(!only.contains_key(header::COOKIE));
    }

    #[test]
    fn request_headers_are_sanitized() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("close, x-secret"),
        );
        headers.insert("x-secret", HeaderValue::from_static("1"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-opngw-identity", HeaderValue::from_static("forged"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(header::TE, HeaderValue::from_static("trailers, deflate"));
        headers.insert(header::ACCEPT, HeaderValue::from_static("*/*"));

        let host = Some(HeaderValue::from_static("api.example.com"));
        prepare_request_headers(&mut headers, host, "10.1.2.3:5555".parse().unwrap(), "rid");

        for gone in [
            "connection",
            "x-secret",
            "keep-alive",
            "x-opngw-identity",
            "upgrade",
        ] {
            assert!(!headers.contains_key(gone), "{gone}");
        }
        assert_eq!(headers["x-forwarded-for"], "10.1.2.3");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers["host"], "api.example.com");
        assert_eq!(headers["x-request-id"], "rid");
        assert_eq!(headers["accept"], "*/*");
        assert_eq!(headers["te"], "trailers");
    }

    #[tokio::test]
    async fn responses_carry_no_connection_headers_over_http2_and_no_content_in_204() {
        use http_body_util::BodyExt as _;
        use hyper::body::Body as _;
        let response = |status: StatusCode| {
            let mut r = Response::new(full("stale"));
            *r.status_mut() = status;
            let h = r.headers_mut();
            h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
            h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
            h.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            h.insert(header::UPGRADE, HeaderValue::from_static("h2c"));
            h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            r
        };
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            let mut r = response(StatusCode::OK);
            finish_response(version, &mut r);
            for gone in ["connection", "keep-alive", "transfer-encoding", "upgrade"] {
                assert!(!r.headers().contains_key(gone), "{version:?} {gone}");
            }
            assert_eq!(r.headers()[header::CONTENT_LENGTH], "5");
            assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "stale");
        }
        // HTTP/1.1 keeps them: a switched WebSocket needs Connection and Upgrade.
        let mut r = response(StatusCode::OK);
        finish_response(http::Version::HTTP_11, &mut r);
        assert!(r.headers().contains_key(header::UPGRADE));

        for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
            let mut r = response(StatusCode::NO_CONTENT);
            finish_response(version, &mut r);
            assert!(
                !r.headers().contains_key(header::CONTENT_LENGTH),
                "{version:?}"
            );
            assert!(r.body().is_end_stream());
            assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
        }
        let mut r = response(StatusCode::NOT_MODIFIED);
        finish_response(http::Version::HTTP_2, &mut r);
        assert_eq!(
            r.headers()[header::CONTENT_LENGTH],
            "5",
            "a 304 names the stored length"
        );
        assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    }

    #[test]
    fn error_body_is_json() {
        let response = Reject::NoHealthyTarget.response("abc");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.headers()[header::RETRY_AFTER], "2");
    }
}
