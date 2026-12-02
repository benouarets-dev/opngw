//! Rule simulation against sampled traffic before activation (M11, PLAN §5.8).
//!
//! Read-only (`config:read`): compiles candidate custom rules, named lists, managed WAF settings
//! and optional route CRS rules, replays them against either live sanitized traffic samples
//! queried from connected gateways (respecting data-region pinning, ADR-0042) or caller-supplied
//! samples, and optionally diffs the outcome against the currently deployed configuration.

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use opngw_core::config::{CrsConfig, CrsUpstream};
use opngw_core::firewall::{ListConfig, RuleAction, RuleConfig, WafConfig, WafMode};
use opngw_core::regional::{QueryFilter, TrafficSample};
use opngw_waf::crs::{ParanoiaLevel, Policy, RuleSet};
use opngw_waf::expr::Lists;
use opngw_waf::simulate::{
    self, Action, Candidate, Comparison, CrsSpec, Decision, ExceptionSpec, MAX_FIELD_BYTES,
    MAX_SAMPLES, ManagedSpec, Mode, Report, RuleSpec, Sample, SampleAuth, SampleBody, SampleBot,
    SampleGeo,
};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::tenant_scope;
use super::firewall::{ListInput, RuleInput, WafInput};
use super::traffic::{partial, region_of};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;
use crate::gateway::{self, TenantRouting, expression_lists};

/// Request body for `POST /api/v1/tenants/{tenant}/firewall/simulate`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SimulateInput {
    /// Optional route to focus on: inherits its draft/deployed CRS policy and filters live gateway
    /// samples to this route's `host/prefix`.
    #[serde(default)]
    pub route_id: Option<Uuid>,
    /// Candidate custom rules; omitted inherits the tenant's enabled draft rules.
    #[serde(default)]
    pub rules: Option<Vec<RuleInput>>,
    /// Candidate named lists; omitted inherits the tenant's draft lists.
    #[serde(default)]
    pub lists: Option<Vec<ListInput>>,
    /// Candidate managed WAF settings; omitted inherits the tenant's draft WAF settings.
    #[serde(default)]
    pub waf: Option<WafInput>,
    /// Candidate route CRS policy: omit to inherit the draft route's CRS, send `null` to simulate
    /// removing CRS, or send an object to test a candidate CRS configuration.
    #[serde(default, deserialize_with = "deserialize_crs_override")]
    #[schema(value_type = Option<Object>)]
    pub crs: CrsOverride,
    /// Compare candidate results with the tenant's currently deployed configuration (default true).
    #[serde(default = "default_true")]
    pub compare_with_deployed: bool,
    /// Optional caller-supplied samples (max 1000). When omitted, sanitized samples are fetched
    /// live from connected gateways (respecting tenant region pinning).
    #[serde(default)]
    pub samples: Option<Vec<SampleInput>>,
    /// Maximum number of live samples to fetch from gateways (default 100, max 500).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Three-state CRS override: omitted inherits the draft route's CRS, `null` removes it, an object
/// replaces it.
#[derive(Debug, Default)]
pub enum CrsOverride {
    /// Inherit the focused route's draft CRS policy (if any).
    #[default]
    Inherit,
    /// Explicitly simulate with CRS removed.
    Clear,
    /// Simulate with the supplied candidate CRS configuration.
    Set(Box<CrsConfig>),
}

const fn default_true() -> bool {
    true
}

fn deserialize_crs_override<'de, D>(deserializer: D) -> Result<CrsOverride, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<CrsConfig>::deserialize(deserializer)? {
        None => CrsOverride::Clear,
        Some(cfg) => CrsOverride::Set(Box::new(cfg)),
    })
}

/// Optional caller-supplied request sample for offline or CI simulation.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SampleInput {
    /// Sample identifier (defaults to `sample-<index>`).
    #[serde(default)]
    pub id: Option<String>,
    /// Client IP address (defaults to `198.51.100.0`).
    #[serde(default)]
    pub ip: Option<String>,
    /// HTTP method (defaults to `GET`).
    #[serde(default = "default_method")]
    pub method: String,
    /// Request host (without port).
    #[serde(default)]
    pub host: String,
    /// Request path starting with `/`.
    pub path: String,
    /// API version name.
    #[serde(default)]
    pub version: String,
    /// Query string without `?`.
    #[serde(default)]
    pub query: String,
    /// Non-sensitive headers (sensitive headers are stripped before evaluation).
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Optional authenticated caller metadata.
    #[serde(default)]
    pub auth: Option<SampleAuthInput>,
    /// Optional `GeoIP` country code (e.g. `DE`).
    #[serde(default)]
    pub country: String,
    /// Optional ASN.
    #[serde(default)]
    pub asn: u32,
    /// Optional AS organization name.
    #[serde(default)]
    pub as_org: String,
    /// Bot score (1–99; default 99).
    #[serde(default = "default_bot_score")]
    pub bot_score: u8,
    /// Verified crawler name.
    #[serde(default)]
    pub bot_verified: String,
    /// TLS JA4 fingerprint.
    #[serde(default)]
    pub ja4: String,
    /// Optional form-urlencoded body.
    #[serde(default)]
    pub form_body: Option<String>,
    /// Optional JSON body string.
    #[serde(default)]
    pub json_body: Option<String>,
}

fn default_method() -> String {
    "GET".into()
}

const fn default_bot_score() -> u8 {
    99
}

/// Caller metadata for a supplied simulation sample.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SampleAuthInput {
    /// `api_key` or `oauth`.
    pub method: String,
    /// Subject.
    pub subject: String,
    /// OAuth client id.
    pub client_id: String,
    /// API key id.
    pub key_id: String,
}

/// Simulation response.
#[derive(Debug, Serialize, ToSchema)]
pub struct SimulateResponse {
    /// Where the samples came from (`live` or `supplied`).
    pub sample_source: &'static str,
    /// Gateways that did not answer a live sample query (`0` for supplied samples).
    pub partial_gateways: usize,
    /// Evaluation of the candidate rules.
    pub candidate: ReportView,
    /// Evaluation of the currently deployed rules (when `compare_with_deployed` is true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ReportView>,
    /// Impact diff between deployed baseline and candidate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffView>,
}

/// Aggregated report for one policy.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReportView {
    /// Total samples evaluated.
    pub total: usize,
    /// Allowed without hits.
    pub allowed: usize,
    /// Allowed with monitor/log hits.
    pub logged: usize,
    /// Blocked requests.
    pub blocked: usize,
    /// Challenged requests.
    pub challenged: usize,
    /// Requests matching rate-limit rules.
    pub rate_limited: usize,
    /// Hit counts per rule and action.
    pub by_rule: Vec<RuleCountView>,
    /// Per-sample outcomes.
    pub samples: Vec<SampleOutcomeView>,
}

/// Aggregated hits for one `(rule, action)` pair.
#[derive(Debug, Serialize, ToSchema)]
pub struct RuleCountView {
    /// Rule identifier.
    pub rule: String,
    /// Action name.
    pub action: String,
    /// Number of matching samples.
    pub count: usize,
}

/// One matched rule on a sample.
#[derive(Debug, Serialize, ToSchema)]
pub struct HitView {
    /// Rule identifier.
    pub rule: String,
    /// Action name.
    pub action: String,
    /// Matched location for managed rules (never the value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Simulated outcome for one sample.
#[derive(Debug, Serialize, ToSchema)]
pub struct SampleOutcomeView {
    /// Sample identifier.
    pub id: String,
    /// Effective decision (`allow`, `log`, `block`, `challenge`, `rate_limit`).
    pub decision: &'static str,
    /// Block status code when `decision == "block"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Inbound CRS anomaly score.
    pub crs_score: u16,
    /// Matched rules in order.
    pub hits: Vec<HitView>,
}

/// Difference for one sample whose decision or matched rules changed.
#[derive(Debug, Serialize, ToSchema)]
pub struct SampleDiffView {
    /// Sample identifier.
    pub id: String,
    /// Decision under baseline.
    pub before: &'static str,
    /// Decision under candidate.
    pub after: &'static str,
    /// Newly matching rules.
    pub added_rules: Vec<String>,
    /// Rules that no longer matched.
    pub removed_rules: Vec<String>,
}

/// Impact summary between deployed baseline and candidate rules.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiffView {
    /// Samples not blocked before that would now be blocked.
    pub newly_blocked: usize,
    /// Samples blocked or challenged before that would now be allowed or logged.
    pub newly_allowed: usize,
    /// Samples not challenged before that would now be challenged.
    pub newly_challenged: usize,
    /// Samples whose decision or matched rules changed.
    pub changed: Vec<SampleDiffView>,
}

/// Simulates draft or candidate firewall, managed WAF and route CRS rules against sampled traffic
/// without activating them (M11, PLAN §5.8).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/firewall/simulate", tag = "firewall",
    request_body = SimulateInput,
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = SimulateResponse), (status = 400, body = super::ErrorBody)))]
pub async fn simulate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<SimulateInput>,
) -> ApiResult<(HeaderMap, Json<SimulateResponse>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;

    let draft = state.config.draft(tenant).await?;
    let focus_route = match input.route_id {
        Some(id) => Some(
            draft
                .routes
                .iter()
                .find(|r| r.id == id)
                .ok_or_else(ApiError::not_found)?
                .clone(),
        ),
        None => None,
    };

    let candidate = build_candidate(&draft, focus_route.as_ref(), &input)?;
    let (sample_source, partial_gateways, samples) = if let Some(supplied) = input.samples {
        ("supplied", 0, parse_supplied_samples(supplied)?)
    } else {
        let limit = input.limit.unwrap_or(100).clamp(1, 500);
        let route_key = focus_route.as_ref().map(route_filter_key);
        let (live, missing) =
            fetch_live_samples(&state, tenant, route_key.as_deref(), limit).await?;
        ("live", missing, live)
    };

    let response = if input.compare_with_deployed {
        let baseline = build_deployed_baseline(&state, tenant, focus_route.as_ref()).await?;
        let comparison = simulate::compare(&baseline, &candidate, &samples);
        response_from_comparison(sample_source, partial_gateways, comparison)
    } else {
        let report = candidate.simulate(&samples);
        SimulateResponse {
            sample_source,
            partial_gateways,
            candidate: ReportView::from(report),
            baseline: None,
            diff: None,
        }
    };

    Ok((partial(partial_gateways), Json(response)))
}

fn route_filter_key(route: &gateway::Route) -> String {
    let host = route.host.as_deref().unwrap_or("*");
    format!("{host}{}", route.prefix)
}

fn build_candidate(
    draft: &gateway::Draft,
    focus_route: Option<&gateway::Route>,
    input: &SimulateInput,
) -> ApiResult<Candidate> {
    let lists = compile_candidate_lists(draft, input.lists.as_deref())?;
    let rule_specs = compile_candidate_rules(draft, input.rules.as_deref())?;
    let managed = map_managed(&compile_candidate_waf(draft, input.waf.as_ref())?);

    let crs_config: Option<&CrsConfig> = match &input.crs {
        CrsOverride::Inherit => focus_route.and_then(|r| r.crs.as_ref()),
        CrsOverride::Clear => None,
        CrsOverride::Set(cfg) => Some(cfg.as_ref()),
    };
    let crs = crs_config.map(compile_crs).transpose()?;

    Candidate::compile(&rule_specs, &lists, Some(managed), crs)
        .map_err(|e| ApiError::bad_request(format!("expression {e}")))
}

fn compile_candidate_lists(
    draft: &gateway::Draft,
    override_lists: Option<&[ListInput]>,
) -> ApiResult<Lists> {
    let Some(raw_lists) = override_lists else {
        return Ok(expression_lists(&draft.lists));
    };
    let configs: Vec<ListConfig> = raw_lists
        .iter()
        .map(|l| ListConfig {
            name: l.name.trim().to_owned(),
            tenant: None,
            items: l
                .items
                .iter()
                .map(|i| i.trim().to_owned())
                .filter(|i| !i.is_empty())
                .collect(),
        })
        .collect();
    opngw_core::firewall::validate(&[], &configs)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(configs.into_iter().map(|l| (l.name, l.items)).collect())
}

fn compile_candidate_rules(
    draft: &gateway::Draft,
    override_rules: Option<&[RuleInput]>,
) -> ApiResult<Vec<RuleSpec>> {
    let Some(raw_rules) = override_rules else {
        return Ok(draft
            .rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| RuleSpec {
                id: r.id.to_string(),
                expression: r.expression.clone(),
                action: map_action(&r.action),
            })
            .collect());
    };
    let mut specs = Vec::new();
    let mut configs = Vec::new();
    for (idx, r) in raw_rules.iter().enumerate() {
        if !r.enabled {
            continue;
        }
        let id = format!("candidate-{}", idx + 1);
        let config = RuleConfig {
            id: id.clone(),
            tenant: None,
            description: r.description.trim().to_owned(),
            expression: r.expression.trim().to_owned(),
            action: r.action.clone(),
        };
        gateway::check_rule_keys(&config.action).map_err(ApiError::bad_request)?;
        specs.push(RuleSpec {
            id,
            expression: config.expression.clone(),
            action: map_action(&config.action),
        });
        configs.push(config);
    }
    opngw_core::firewall::validate(&configs, &[])
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(specs)
}

fn compile_candidate_waf(
    draft: &gateway::Draft,
    override_waf: Option<&WafInput>,
) -> ApiResult<WafConfig> {
    if let Some(w) = override_waf {
        let cfg = WafConfig {
            tenant: None,
            mode: w.mode,
            disabled: w.disabled.clone(),
            exceptions: w.exceptions.clone(),
            spam: w.spam.clone(),
            response: w.response.clone(),
            leaked_credentials: w.leaked_credentials.clone(),
            sequences: w.sequences.clone(),
            script_monitoring: w.script_monitoring.clone(),
            ddos: w.ddos.clone(),
        };
        opngw_core::firewall::validate_waf(&cfg)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        return Ok(cfg);
    }
    Ok(match &draft.waf {
        Some(w) => WafConfig {
            tenant: None,
            mode: w.mode,
            disabled: w.disabled.clone(),
            exceptions: w.exceptions.clone(),
            spam: w.spam.clone(),
            response: w.response.clone(),
            leaked_credentials: w.leaked_credentials.clone(),
            sequences: w.sequences.clone(),
            script_monitoring: w.script_monitoring.clone(),
            ddos: w.ddos.clone(),
        },
        None => WafConfig {
            tenant: None,
            mode: WafMode::Monitor,
            disabled: Vec::new(),
            exceptions: Vec::new(),
            spam: opngw_core::firewall::SpamConfig::default(),
            response: opngw_core::firewall::ResponseInspectionConfig::default(),
            leaked_credentials: opngw_core::firewall::LeakedCredentialsConfig::default(),
            sequences: Vec::new(),
            script_monitoring: opngw_core::firewall::ScriptMonitoringConfig::default(),
            ddos: opngw_core::firewall::DdosConfig::default(),
        },
    })
}

async fn build_deployed_baseline(
    state: &AppState,
    tenant: Uuid,
    focus_route: Option<&gateway::Route>,
) -> ApiResult<Candidate> {
    let deployments = state.config.deployments(tenant).await?;
    let Some(latest) = deployments.first() else {
        return Candidate::compile(
            &[],
            &Lists::new(),
            Some(ManagedSpec {
                mode: Mode::Monitor,
                disabled: Vec::new(),
                exceptions: Vec::new(),
            }),
            None,
        )
        .map_err(|e| ApiError::internal(&e));
    };
    let Some(routing) = state
        .config
        .deployment_config(tenant, latest.revision)
        .await?
    else {
        return Candidate::compile(&[], &Lists::new(), None, None)
            .map_err(|e| ApiError::internal(&e));
    };
    baseline_from_routing(&routing, focus_route)
}

fn baseline_from_routing(
    routing: &TenantRouting,
    focus_route: Option<&gateway::Route>,
) -> ApiResult<Candidate> {
    let lists: Lists = routing
        .lists
        .iter()
        .map(|l| (l.name.clone(), l.items.clone()))
        .collect();
    let rules: Vec<RuleSpec> = routing
        .rules
        .iter()
        .map(|r| RuleSpec {
            id: r.id.clone(),
            expression: r.expression.clone(),
            action: map_action(&r.action),
        })
        .collect();
    let managed = routing.waf.as_ref().map_or_else(
        || ManagedSpec {
            mode: Mode::Monitor,
            disabled: Vec::new(),
            exceptions: Vec::new(),
        },
        map_managed,
    );
    let deployed_crs = focus_route.and_then(|target| {
        routing
            .routes
            .iter()
            .find(|r| r.host == target.host && r.prefix == target.prefix)
            .and_then(|r| r.crs.as_ref())
    });
    let crs = deployed_crs.map(compile_crs).transpose()?;
    Candidate::compile(&rules, &lists, Some(managed), crs)
        .map_err(|e| ApiError::internal(&format!("deployed rule did not compile: {e}")))
}

fn compile_crs(config: &CrsConfig) -> ApiResult<CrsSpec> {
    gateway::validate_crs(config).map_err(ApiError::bad_request)?;
    let rules = match config.upstream {
        None => RuleSet::import(&config.rules),
        Some(CrsUpstream::OwaspCrs4252ProtocolSubset) => {
            RuleSet::import_owasp_crs_4_25_2_protocol_subset(&config.rules)
        }
    }
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let paranoia = match config.paranoia.unwrap_or(1) {
        1 => ParanoiaLevel::One,
        2 => ParanoiaLevel::Two,
        3 => ParanoiaLevel::Three,
        4 => ParanoiaLevel::Four,
        _ => return Err(ApiError::bad_request("paranoia must be between 1 and 4")),
    };
    let threshold = config
        .threshold
        .unwrap_or_else(|| NonZeroU16::new(5).unwrap_or(NonZeroU16::MIN));
    Ok(CrsSpec {
        rules,
        policy: Policy {
            paranoia,
            threshold,
        },
        mode: map_mode(config.mode),
    })
}

const fn map_action(action: &RuleAction) -> Action {
    match action {
        RuleAction::Block { status } => Action::Block(*status),
        RuleAction::Log => Action::Log,
        RuleAction::Skip => Action::Skip,
        RuleAction::Challenge => Action::Challenge,
        RuleAction::SetHeader { .. } => Action::SetHeader,
        RuleAction::RateLimit { .. } => Action::RateLimit,
    }
}

const fn map_mode(mode: WafMode) -> Mode {
    match mode {
        WafMode::Off => Mode::Off,
        WafMode::Monitor => Mode::Monitor,
        WafMode::Block => Mode::Block,
    }
}

fn map_managed(waf: &WafConfig) -> ManagedSpec {
    ManagedSpec {
        mode: map_mode(waf.mode),
        disabled: waf.disabled.clone(),
        exceptions: waf
            .exceptions
            .iter()
            .map(|e| ExceptionSpec {
                rule: e.rule.clone(),
                path_prefix: e.path_prefix.clone(),
                location: e.location.clone(),
            })
            .collect(),
    }
}

fn parse_supplied_samples(raw: Vec<SampleInput>) -> ApiResult<Vec<Sample>> {
    if raw.len() > MAX_SAMPLES {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_SAMPLES} samples may be simulated at once"
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    for (idx, item) in raw.into_iter().enumerate() {
        if !item.path.starts_with('/') || item.path.len() > MAX_FIELD_BYTES {
            return Err(ApiError::bad_request(format!(
                "sample {}: path must start with / and be at most {MAX_FIELD_BYTES} bytes",
                idx + 1
            )));
        }
        let ip = match item.ip.as_deref() {
            None | Some("") => IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            Some(s) => s.parse::<IpAddr>().map_err(|_| {
                ApiError::bad_request(format!("sample {}: invalid ip {s:?}", idx + 1))
            })?,
        };
        let method = item.method.trim().to_ascii_uppercase();
        if axum::http::Method::from_bytes(method.as_bytes()).is_err() {
            return Err(ApiError::bad_request(format!(
                "sample {}: invalid HTTP method {:?}",
                idx + 1,
                item.method
            )));
        }
        let body = match (item.form_body, item.json_body) {
            (Some(_), Some(_)) => {
                return Err(ApiError::bad_request(format!(
                    "sample {}: set at most one of form_body or json_body",
                    idx + 1
                )));
            }
            (Some(form), None) => Some(SampleBody::Form(form)),
            (None, Some(json)) => Some(SampleBody::Json(json.into_bytes())),
            (None, None) => None,
        };
        out.push(Sample {
            id: item.id.unwrap_or_else(|| format!("sample-{}", idx + 1)),
            ip,
            method,
            host: item.host,
            path: item.path,
            version: item.version,
            query: item.query,
            headers: item.headers,
            auth: item.auth.map(|a| SampleAuth {
                method: a.method,
                subject: a.subject,
                client_id: a.client_id,
                key_id: a.key_id,
            }),
            geo: SampleGeo {
                country: item.country,
                asn: item.asn,
                as_org: item.as_org,
            },
            bot: SampleBot {
                score: item.bot_score.clamp(1, 99),
                verified: item.bot_verified,
            },
            ja4: item.ja4,
            body,
        });
    }
    Ok(out)
}

async fn fetch_live_samples(
    state: &AppState,
    tenant: Uuid,
    route: Option<&str>,
    limit: usize,
) -> ApiResult<(Vec<Sample>, usize)> {
    let filter = QueryFilter {
        route: route.map(str::to_owned),
        limit,
        ..QueryFilter::default()
    };
    let body = serde_json::to_vec(&filter).unwrap_or_default();
    let answers = match region_of(state, tenant).await? {
        Some(region) => {
            state
                .hub
                .regional()
                .ask(&region, tenant, "traffic_samples", &body)
                .await
        }
        None => {
            state
                .hub
                .regional()
                .ask_all(tenant, "traffic_samples", &body)
                .await
        }
    };
    let mut missing = answers.missing;
    let mut raw: Vec<TrafficSample> = Vec::new();
    for payload in answers.payloads {
        match serde_json::from_slice::<Vec<TrafficSample>>(&payload) {
            Ok(mut batch) => raw.append(&mut batch),
            Err(_) => missing += 1,
        }
    }
    raw.sort_by_key(|s| std::cmp::Reverse(s.at_ms));
    raw.truncate(limit);
    let samples = raw.into_iter().map(sample_from_traffic).collect();
    Ok((samples, missing))
}

fn sample_from_traffic(t: TrafficSample) -> Sample {
    let ip = t
        .client_ip
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let auth = (!t.auth_method.is_empty()).then(|| SampleAuth {
        method: t.auth_method,
        subject: String::new(),
        client_id: t.auth_client_id,
        key_id: t.auth_key_id,
    });
    Sample {
        id: t.request_id,
        ip,
        method: t.method,
        host: t.host,
        path: t.path,
        version: t.version,
        query: t.query,
        headers: t.headers,
        auth,
        geo: SampleGeo {
            country: t.country,
            asn: t.asn,
            as_org: t.as_org,
        },
        bot: SampleBot {
            score: t.bot_score.clamp(1, 99),
            verified: t.bot_verified,
        },
        ja4: t.ja4,
        body: None,
    }
}

const fn decision_label(decision: Decision) -> (&'static str, Option<u16>) {
    match decision {
        Decision::Allow => ("allow", None),
        Decision::Log => ("log", None),
        Decision::Block(status) => ("block", Some(status)),
        Decision::Challenge => ("challenge", None),
        Decision::RateLimit => ("rate_limit", None),
    }
}

impl From<Report> for ReportView {
    fn from(r: Report) -> Self {
        Self {
            total: r.total,
            allowed: r.allowed,
            logged: r.logged,
            blocked: r.blocked,
            challenged: r.challenged,
            rate_limited: r.rate_limited,
            by_rule: r
                .by_rule
                .into_iter()
                .map(|c| RuleCountView {
                    rule: c.rule,
                    action: c.action.to_owned(),
                    count: c.count,
                })
                .collect(),
            samples: r
                .samples
                .into_iter()
                .map(|s| {
                    let (decision, status) = decision_label(s.decision);
                    SampleOutcomeView {
                        id: s.id,
                        decision,
                        status,
                        crs_score: s.crs_score,
                        hits: s
                            .hits
                            .into_iter()
                            .map(|h| HitView {
                                rule: h.rule,
                                action: h.action.to_owned(),
                                location: h.location,
                            })
                            .collect(),
                    }
                })
                .collect(),
        }
    }
}

fn response_from_comparison(
    sample_source: &'static str,
    partial_gateways: usize,
    comparison: Comparison,
) -> SimulateResponse {
    SimulateResponse {
        sample_source,
        partial_gateways,
        candidate: ReportView::from(comparison.candidate),
        baseline: Some(ReportView::from(comparison.baseline)),
        diff: Some(DiffView {
            newly_blocked: comparison.newly_blocked,
            newly_allowed: comparison.newly_allowed,
            newly_challenged: comparison.newly_challenged,
            changed: comparison
                .changed
                .into_iter()
                .map(|d| SampleDiffView {
                    id: d.id,
                    before: decision_label(d.before).0,
                    after: decision_label(d.after).0,
                    added_rules: d.added_rules,
                    removed_rules: d.removed_rules,
                })
                .collect(),
        }),
    }
}
