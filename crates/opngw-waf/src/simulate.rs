//! Rule simulation against sampled traffic before activation (M11, PLAN §5.8).
//!
//! Evaluates custom rules, managed ruleset settings (with exceptions) and imported CRS rules
//! against bounded, header-sanitized traffic samples, and optionally diffs a candidate policy
//! against a baseline (deployed) policy without touching live traffic.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

use crate::crs::{self, Policy, RuleSet};
use crate::expr::{Auth, Bot, CompileError, Expression, Geo, Lists, Request};
use crate::managed::{self, Body, Categories, Target};

/// Maximum number of samples accepted in one simulation run.
pub const MAX_SAMPLES: usize = 1_000;
/// Maximum number of non-sensitive headers retained per sample.
pub const MAX_HEADERS: usize = 32;
/// Maximum byte length of a single header name.
pub const MAX_HEADER_NAME: usize = 128;
/// Maximum byte length of a single header value.
pub const MAX_HEADER_VALUE: usize = 1_024;
/// Maximum byte length of scalar string fields (`path`, `query`, `host`).
pub const MAX_FIELD_BYTES: usize = 2_048;
/// Maximum byte length of an optional supplied sample body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Truncates `text` on a UTF-8 character boundary to at most `max_bytes`.
#[must_use]
pub fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Whether `name` carries credentials, cookies, tokens or internal gateway identity headers and
/// must never be stored in or evaluated from traffic samples.
#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    ) || lower.starts_with("x-opngw-")
}

/// Drops sensitive headers, lowercases names, truncates values and enforces [`MAX_HEADERS`].
#[must_use]
pub fn sanitize_headers<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        if out.len() >= MAX_HEADERS {
            break;
        }
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME
            || is_sensitive_header(&name)
            || HeaderName::from_bytes(name.as_bytes()).is_err()
        {
            continue;
        }
        let value = truncate_utf8(value, MAX_HEADER_VALUE);
        if HeaderValue::from_str(&value).is_err() {
            continue;
        }
        out.push((name, value));
    }
    out
}

/// Authenticated caller metadata attached to a sample.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleAuth {
    /// `api_key` or `oauth`.
    pub method: String,
    /// Subject.
    pub subject: String,
    /// OAuth client id.
    pub client_id: String,
    /// API key id.
    pub key_id: String,
}

/// `GeoIP` metadata attached to a sample.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleGeo {
    /// ISO 3166-1 alpha-2 country code.
    pub country: String,
    /// Autonomous system number.
    pub asn: u32,
    /// Organization name.
    pub as_org: String,
}

/// Bot signals attached to a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleBot {
    /// 1 (automated) to 99 (human).
    pub score: u8,
    /// Verified crawler name, empty if none.
    pub verified: String,
}

impl Default for SampleBot {
    fn default() -> Self {
        Self {
            score: 99,
            verified: String::new(),
        }
    }
}

/// Optional body supplied explicitly for offline simulation (live sampling never captures bodies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleBody {
    /// `application/x-www-form-urlencoded`.
    Form(String),
    /// `application/json`.
    Json(Vec<u8>),
}

/// One sanitized request sample evaluated by [`Candidate::simulate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    /// Identifier of this sample (e.g. request id or synthetic index).
    pub id: String,
    /// Client (or pseudonymized network) address.
    pub ip: IpAddr,
    /// HTTP method.
    pub method: String,
    /// Request host (without port).
    pub host: String,
    /// Path without the API version segment.
    pub path: String,
    /// API version name, empty if unversioned.
    pub version: String,
    /// Query string without `?`.
    pub query: String,
    /// Non-sensitive headers (sensitive headers are stripped again before evaluation).
    pub headers: Vec<(String, String)>,
    /// Authenticated caller, if any.
    pub auth: Option<SampleAuth>,
    /// `GeoIP` signals.
    pub geo: SampleGeo,
    /// Bot signals.
    pub bot: SampleBot,
    /// TLS JA4 fingerprint.
    pub ja4: String,
    /// Optional body (for caller-supplied samples only).
    pub body: Option<SampleBody>,
}

/// Action of a custom rule in simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Block with HTTP status.
    Block(u16),
    /// Log only.
    Log,
    /// Stop evaluating further rules.
    Skip,
    /// Issue proof-of-work challenge.
    Challenge,
    /// Add upstream header and continue.
    SetHeader,
    /// Rate-limiting rule matched (simulation counts matching traffic; no live counters mutated).
    RateLimit,
}

impl Action {
    /// Machine-readable action name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Block(_) => "block",
            Self::Log => "log",
            Self::Skip => "skip",
            Self::Challenge => "challenge",
            Self::SetHeader => "set_header",
            Self::RateLimit => "rate_limit",
        }
    }
}

/// Custom rule input to compile into a [`Candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    /// Rule identifier.
    pub id: String,
    /// Typed expression (ADR-0019).
    pub expression: String,
    /// Action on match.
    pub action: Action,
}

/// Evaluation mode for managed WAF or route CRS rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Disabled.
    Off,
    /// Record hits without blocking.
    #[default]
    Monitor,
    /// Block matching requests with 403.
    Block,
}

/// Exception ignoring a managed WAF finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionSpec {
    /// Rule id (`sqli.union`) or category (`sqli`).
    pub rule: String,
    /// Optional path prefix.
    pub path_prefix: Option<String>,
    /// Optional exact location (`arg:q`, `header:user-agent`, …).
    pub location: Option<String>,
}

impl ExceptionSpec {
    fn covers(&self, rule: &str, location: &str, path: &str) -> bool {
        let rule_ok = rule == self.rule
            || rule
                .strip_prefix(self.rule.as_str())
                .is_some_and(|rest| rest.starts_with('.'));
        rule_ok
            && self
                .path_prefix
                .as_deref()
                .is_none_or(|p| path.starts_with(p))
            && self.location.as_deref().is_none_or(|l| l == location)
    }
}

/// Managed ruleset configuration for simulation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedSpec {
    /// Mode.
    pub mode: Mode,
    /// Disabled categories.
    pub disabled: Vec<String>,
    /// False-positive exceptions.
    pub exceptions: Vec<ExceptionSpec>,
}

/// Route CRS configuration for simulation.
#[derive(Debug)]
pub struct CrsSpec {
    /// Compiled `SecLang` ruleset.
    pub rules: RuleSet,
    /// Paranoia level and anomaly threshold.
    pub policy: Policy,
    /// Mode.
    pub mode: Mode,
}

#[derive(Debug)]
struct CompiledRule {
    id: String,
    action: Action,
    expression: Expression,
    after_auth: bool,
}

/// Compiled rule bundle ready to evaluate against sampled requests.
#[derive(Debug)]
pub struct Candidate {
    rules: Vec<CompiledRule>,
    managed_mode: Mode,
    managed_categories: Categories,
    managed_exceptions: Vec<ExceptionSpec>,
    crs: Option<CrsSpec>,
}

/// Why compiling a [`Candidate`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("rule {rule}: {error}")]
pub struct SimulationError {
    /// Identifier of the failing rule.
    pub rule: String,
    /// Underlying expression compilation error.
    pub error: CompileError,
}

impl Candidate {
    /// Compiles custom rules, managed settings and optional route CRS rules once for replay across
    /// any number of samples.
    ///
    /// # Errors
    ///
    /// Returns [`SimulationError`] if a custom rule expression fails to compile against `lists`.
    pub fn compile(
        rules: &[RuleSpec],
        lists: &Lists,
        managed: Option<ManagedSpec>,
        crs: Option<CrsSpec>,
    ) -> Result<Self, SimulationError> {
        let mut compiled = Vec::with_capacity(rules.len());
        for spec in rules {
            let expression =
                Expression::compile(&spec.expression, lists).map_err(|error| SimulationError {
                    rule: spec.id.clone(),
                    error,
                })?;
            let after_auth = expression.uses_auth();
            compiled.push(CompiledRule {
                id: spec.id.clone(),
                action: spec.action,
                expression,
                after_auth,
            });
        }
        let managed = managed.unwrap_or_default();
        let managed_categories = Categories::without(&managed.disabled);
        Ok(Self {
            rules: compiled,
            managed_mode: managed.mode,
            managed_categories,
            managed_exceptions: managed.exceptions,
            crs,
        })
    }

    /// Evaluates one sanitized sample through the gateway WAF pipeline.
    #[must_use]
    pub fn evaluate(&self, sample: &Sample) -> SampleOutcome {
        let sanitized =
            sanitize_headers(sample.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let mut headers = HeaderMap::new();
        for (name, value) in &sanitized {
            if let (Ok(k), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.append(k, v);
            }
        }
        let path = truncate_utf8(&sample.path, MAX_FIELD_BYTES);
        let query = truncate_utf8(&sample.query, MAX_FIELD_BYTES);
        let host = truncate_utf8(&sample.host, MAX_FIELD_BYTES);

        let auth = sample.auth.as_ref().map(|a| Auth {
            method: a.method.as_str(),
            subject: a.subject.as_str(),
            client_id: a.client_id.as_str(),
            key_id: a.key_id.as_str(),
        });
        let req = Request {
            ip: sample.ip,
            method: sample.method.as_str(),
            host: &host,
            path: &path,
            version: sample.version.as_str(),
            query: &query,
            headers: &headers,
            auth,
            geo: Geo {
                country: sample.geo.country.as_str(),
                asn: sample.geo.asn,
                as_org: sample.geo.as_org.as_str(),
            },
            bot: Bot {
                score: sample.bot.score,
                verified: sample.bot.verified.as_str(),
            },
            ja4: sample.ja4.as_str(),
        };

        let mut state = EvalState::default();
        self.eval_custom(false, &req, &mut state);
        self.eval_managed(&path, &query, &headers, sample.body.as_ref(), &mut state);
        self.eval_crs(&sample.method, &path, &query, &headers, &mut state);
        if !state.stopped() && sample.auth.is_some() {
            self.eval_custom(true, &req, &mut state);
        }

        SampleOutcome {
            id: sample.id.clone(),
            decision: state.decision(),
            crs_score: state.crs_score,
            hits: state.hits,
        }
    }

    fn eval_managed(
        &self,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        sample_body: Option<&SampleBody>,
        state: &mut EvalState,
    ) {
        if state.stopped() || self.managed_mode == Mode::Off {
            return;
        }
        let body = sample_body.and_then(|b| match b {
            SampleBody::Form(s) if s.len() <= MAX_BODY_BYTES => Some(Body::Form(s.as_str())),
            SampleBody::Json(b) if b.len() <= MAX_BODY_BYTES => Some(Body::Json(b.as_slice())),
            _ => None,
        });
        let target = Target {
            path,
            query,
            headers,
            body,
        };
        let block = self.managed_mode == Mode::Block;
        for finding in managed::inspect(&target, self.managed_categories) {
            if self
                .managed_exceptions
                .iter()
                .any(|e| e.covers(finding.rule, &finding.location.0, path))
            {
                continue;
            }
            state.hits.push(Hit {
                rule: format!("managed:{}", finding.rule),
                action: if block { "block" } else { "log" },
                location: Some(finding.location.0),
            });
            if block {
                state.block = Some(403);
            }
        }
    }

    fn eval_crs(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        state: &mut EvalState,
    ) {
        if state.stopped() {
            return;
        }
        let Some(crs) = &self.crs else { return };
        if crs.mode == Mode::Off {
            return;
        }
        let Some(http_req) = build_http_request(method, path, query, headers) else {
            return;
        };
        let assessment: crs::Assessment = crs.rules.assess(&http_req, crs.policy);
        state.crs_score = assessment.score;
        let blocked = assessment.blocked && crs.mode == Mode::Block;
        for id in assessment.rule_ids {
            state.hits.push(Hit {
                rule: format!("crs:{id}"),
                action: if blocked { "block" } else { "log" },
                location: None,
            });
        }
        if blocked {
            state.block = Some(403);
        }
    }

    fn eval_custom(&self, after_auth: bool, request: &Request<'_>, state: &mut EvalState) {
        if state.stopped() {
            return;
        }
        for rule in &self.rules {
            if rule.after_auth != after_auth || !rule.expression.matches(request) {
                continue;
            }
            state.hits.push(Hit {
                rule: rule.id.clone(),
                action: rule.action.name(),
                location: None,
            });
            match rule.action {
                Action::Block(status) => {
                    state.block = Some(status);
                    return;
                }
                Action::Skip => {
                    state.skipped = true;
                    return;
                }
                Action::Challenge => {
                    state.challenge = true;
                    return;
                }
                Action::RateLimit => {
                    state.rate_limited = true;
                }
                Action::Log | Action::SetHeader => {}
            }
        }
    }

    /// Evaluates up to [`MAX_SAMPLES`] samples and aggregates counts per decision and per rule.
    #[must_use]
    pub fn simulate(&self, samples: &[Sample]) -> Report {
        let slice = &samples[..samples.len().min(MAX_SAMPLES)];
        let mut outcomes = Vec::with_capacity(slice.len());
        let mut counts: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
        let (mut allowed, mut logged, mut blocked, mut challenged, mut rate_limited) =
            (0, 0, 0, 0, 0);

        for sample in slice {
            let outcome = self.evaluate(sample);
            match outcome.decision {
                Decision::Allow => allowed += 1,
                Decision::Log => logged += 1,
                Decision::Block(_) => blocked += 1,
                Decision::Challenge => challenged += 1,
                Decision::RateLimit => rate_limited += 1,
            }
            for hit in &outcome.hits {
                *counts.entry((hit.rule.clone(), hit.action)).or_insert(0) += 1;
            }
            outcomes.push(outcome);
        }

        let mut by_rule: Vec<RuleCount> = counts
            .into_iter()
            .map(|((rule, action), count)| RuleCount {
                rule,
                action,
                count,
            })
            .collect();
        by_rule.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(&b.rule)));

        Report {
            total: outcomes.len(),
            allowed,
            logged,
            blocked,
            challenged,
            rate_limited,
            by_rule,
            samples: outcomes,
        }
    }
}

/// Evaluates both `baseline` (e.g. currently deployed) and `candidate` (e.g. draft) against the
/// exact same traffic samples and computes the impact diff.
#[must_use]
pub fn compare(baseline: &Candidate, candidate: &Candidate, samples: &[Sample]) -> Comparison {
    let base_report = baseline.simulate(samples);
    let cand_report = candidate.simulate(samples);

    let (mut newly_blocked, mut newly_allowed, mut newly_challenged) = (0, 0, 0);
    let mut changed = Vec::new();

    for (b, c) in base_report.samples.iter().zip(&cand_report.samples) {
        let was_blocked = matches!(b.decision, Decision::Block(_));
        let is_blocked = matches!(c.decision, Decision::Block(_));
        let was_enforced = was_blocked || matches!(b.decision, Decision::Challenge);
        let is_enforced = is_blocked || matches!(c.decision, Decision::Challenge);

        if !was_blocked && is_blocked {
            newly_blocked += 1;
        }
        if was_enforced && !is_enforced {
            newly_allowed += 1;
        }
        if !matches!(b.decision, Decision::Challenge) && matches!(c.decision, Decision::Challenge) {
            newly_challenged += 1;
        }

        let before_rules: BTreeSet<&str> = b.hits.iter().map(|h| h.rule.as_str()).collect();
        let after_rules: BTreeSet<&str> = c.hits.iter().map(|h| h.rule.as_str()).collect();
        let added_rules: Vec<String> = after_rules
            .difference(&before_rules)
            .map(|r| (*r).to_owned())
            .collect();
        let removed_rules: Vec<String> = before_rules
            .difference(&after_rules)
            .map(|r| (*r).to_owned())
            .collect();

        if b.decision != c.decision || !added_rules.is_empty() || !removed_rules.is_empty() {
            changed.push(SampleDiff {
                id: c.id.clone(),
                before: b.decision,
                after: c.decision,
                added_rules,
                removed_rules,
            });
        }
    }

    Comparison {
        baseline: base_report,
        candidate: cand_report,
        newly_blocked,
        newly_allowed,
        newly_challenged,
        changed,
    }
}

fn build_http_request(
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
) -> Option<http::Request<()>> {
    let method = Method::from_bytes(method.as_bytes()).ok()?;
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let uri: Uri = target.parse().ok()?;
    let mut builder = http::Request::builder().method(method).uri(uri);
    if let Some(map) = builder.headers_mut() {
        *map = headers.clone();
    }
    builder.body(()).ok()
}

#[derive(Default)]
struct EvalState {
    block: Option<u16>,
    challenge: bool,
    skipped: bool,
    rate_limited: bool,
    crs_score: u16,
    hits: Vec<Hit>,
}

impl EvalState {
    const fn stopped(&self) -> bool {
        self.skipped || self.block.is_some() || self.challenge
    }

    fn decision(&self) -> Decision {
        if let Some(status) = self.block {
            Decision::Block(status)
        } else if self.challenge {
            Decision::Challenge
        } else if self.rate_limited {
            Decision::RateLimit
        } else if self.hits.iter().any(|h| h.action == "log") {
            Decision::Log
        } else {
            Decision::Allow
        }
    }
}

/// Final simulated decision for one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Request would pass untouched.
    Allow,
    /// Request would pass, emitting security event(s) in monitor/log mode.
    Log,
    /// Request would be rejected with this HTTP status.
    Block(u16),
    /// Request would receive a proof-of-work challenge.
    Challenge,
    /// Request matched a custom rate-limit rule.
    RateLimit,
}

/// One matched rule during simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Rule identifier (`<uuid>`, `managed:<id>`, `crs:<id>`).
    pub rule: String,
    /// Action (`block`, `log`, `skip`, `challenge`, `rate_limit`, `set_header`).
    pub action: &'static str,
    /// Optional location for managed rules (`arg:q`, `path`, …).
    pub location: Option<String>,
}

/// Simulation result for a single sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleOutcome {
    /// Sample identifier.
    pub id: String,
    /// Effective decision.
    pub decision: Decision,
    /// Inbound CRS anomaly score (0 when no CRS rules matched or CRS is off).
    pub crs_score: u16,
    /// Matched rules in evaluation order.
    pub hits: Vec<Hit>,
}

/// Aggregated hit count for one `(rule, action)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCount {
    /// Rule identifier.
    pub rule: String,
    /// Action name.
    pub action: &'static str,
    /// Number of samples that triggered this hit.
    pub count: usize,
}

/// Aggregated report for one [`Candidate`] across a set of samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Total samples evaluated.
    pub total: usize,
    /// Samples with [`Decision::Allow`].
    pub allowed: usize,
    /// Samples with [`Decision::Log`].
    pub logged: usize,
    /// Samples with [`Decision::Block`].
    pub blocked: usize,
    /// Samples with [`Decision::Challenge`].
    pub challenged: usize,
    /// Samples with [`Decision::RateLimit`].
    pub rate_limited: usize,
    /// Hit counts grouped by `(rule, action)`, highest count first.
    pub by_rule: Vec<RuleCount>,
    /// Per-sample outcomes.
    pub samples: Vec<SampleOutcome>,
}

/// Difference between baseline and candidate for one sample whose decision or hits changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleDiff {
    /// Sample identifier.
    pub id: String,
    /// Decision under baseline.
    pub before: Decision,
    /// Decision under candidate.
    pub after: Decision,
    /// Rules that matched under candidate but not baseline.
    pub added_rules: Vec<String>,
    /// Rules that matched under baseline but not candidate.
    pub removed_rules: Vec<String>,
}

/// Impact comparison between baseline (deployed) and candidate (draft) rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// Baseline report.
    pub baseline: Report,
    /// Candidate report.
    pub candidate: Report,
    /// Samples that were not blocked before and would now be blocked.
    pub newly_blocked: usize,
    /// Samples that were blocked/challenged before and would now be allowed/logged.
    pub newly_allowed: usize,
    /// Samples that were not challenged before and would now be challenged.
    pub newly_challenged: usize,
    /// Individual samples whose decision or matched rules changed.
    pub changed: Vec<SampleDiff>,
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::num::NonZeroU16;

    use super::*;
    use crate::crs::{ParanoiaLevel, Policy, RuleSet};

    fn sample(id: &str, path: &str, query: &str, headers: &[(&str, &str)]) -> Sample {
        Sample {
            id: id.into(),
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            method: "GET".into(),
            host: "api.example.com".into(),
            path: path.into(),
            version: String::new(),
            query: query.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            auth: None,
            geo: SampleGeo::default(),
            bot: SampleBot::default(),
            ja4: String::new(),
            body: None,
        }
    }

    #[test]
    fn strips_sensitive_headers_and_bounds_header_count() {
        let raw = [
            ("Authorization", "Bearer secret-token"),
            ("Cookie", "session=supersecret"),
            ("X-Api-Key", "opngw_live_secret"),
            ("X-Opngw-Identity", "forged.jwt"),
            ("User-Agent", "curl/8.0"),
        ];
        let clean = sanitize_headers(raw);
        assert_eq!(clean, vec![("user-agent".into(), "curl/8.0".into())]);

        let many: Vec<(String, String)> = (0..50)
            .map(|i| (format!("x-custom-{i}"), "ok".into()))
            .collect();
        let clean = sanitize_headers(many.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        assert_eq!(clean.len(), MAX_HEADERS);
    }

    fn test_candidate(lists: &Lists) -> Candidate {
        let crs_src = r#"SecRule REQUEST_HEADERS:User-Agent "@streq " "id:920330,phase:1,severity:'NOTICE',tag:'paranoia-level/1'""#;
        let crs = CrsSpec {
            rules: RuleSet::import(crs_src).unwrap(),
            policy: Policy {
                paranoia: ParanoiaLevel::One,
                threshold: NonZeroU16::new(2).unwrap(),
            },
            mode: Mode::Block,
        };
        Candidate::compile(
            &[
                RuleSpec {
                    id: "skip-health".into(),
                    expression: r#"http.path == "/health""#.into(),
                    action: Action::Skip,
                },
                RuleSpec {
                    id: "block-admin".into(),
                    expression: r#"http.path starts_with "/admin" and ip.src in $blocked_nets"#
                        .into(),
                    action: Action::Block(403),
                },
                RuleSpec {
                    id: "after-auth-log".into(),
                    expression: r#"auth.client_id == "legacy-cli""#.into(),
                    action: Action::Log,
                },
            ],
            lists,
            Some(ManagedSpec {
                mode: Mode::Block,
                disabled: vec![],
                exceptions: vec![ExceptionSpec {
                    rule: "sqli".into(),
                    path_prefix: Some("/search".into()),
                    location: Some("arg:q".into()),
                }],
            }),
            Some(crs),
        )
        .unwrap()
    }

    #[test]
    fn simulates_custom_managed_and_crs_rules_and_computes_diff() {
        let mut lists = Lists::new();
        lists.insert("blocked_nets".into(), vec!["203.0.113.0/24".into()]);

        let baseline = Candidate::compile(
            &[],
            &lists,
            Some(ManagedSpec {
                mode: Mode::Monitor,
                disabled: vec![],
                exceptions: vec![],
            }),
            None,
        )
        .unwrap();
        let candidate = test_candidate(&lists);

        let mut admin_hit = sample("s-admin", "/admin/users", "", &[("user-agent", "Mozilla")]);
        admin_hit.ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        let mut auth_sample = sample("s-auth", "/orders", "", &[("user-agent", "cli/1.0")]);
        auth_sample.auth = Some(SampleAuth {
            method: "oauth".into(),
            subject: "u-1".into(),
            client_id: "legacy-cli".into(),
            key_id: String::new(),
        });

        let samples = vec![
            sample("s-ok", "/orders", "", &[("user-agent", "Mozilla/5.0")]),
            sample(
                "s-health",
                "/health",
                "q=1' UNION SELECT 1--",
                &[("user-agent", "")],
            ),
            admin_hit,
            sample("s-crs", "/orders", "", &[("user-agent", "")]),
            sample(
                "s-sqli",
                "/orders",
                "q=1' UNION SELECT password FROM users--",
                &[("user-agent", "Mozilla")],
            ),
            sample(
                "s-excepted",
                "/search",
                "q=1' UNION SELECT password FROM users--",
                &[("user-agent", "Mozilla")],
            ),
            auth_sample,
        ];

        let cmp = compare(&baseline, &candidate, &samples);
        assert_eq!(cmp.baseline.total, 7);
        assert_eq!(cmp.baseline.blocked, 0);
        assert_eq!(cmp.candidate.blocked, 3, "{:?}", cmp.candidate.samples);
        assert_eq!(cmp.newly_blocked, 3);
        assert_eq!(cmp.newly_allowed, 0);

        let by_id = |id: &str| cmp.candidate.samples.iter().find(|s| s.id == id).unwrap();
        assert_eq!(by_id("s-ok").decision, Decision::Allow);
        assert_eq!(by_id("s-health").decision, Decision::Allow);
        assert_eq!(by_id("s-admin").decision, Decision::Block(403));
        assert_eq!(by_id("s-crs").decision, Decision::Block(403));
        assert_eq!(by_id("s-crs").crs_score, 2);
        assert_eq!(by_id("s-sqli").decision, Decision::Block(403));
        assert_eq!(by_id("s-excepted").decision, Decision::Allow);
        assert_eq!(by_id("s-auth").decision, Decision::Log);
    }

    #[test]
    fn sensitive_headers_cannot_match_rules_during_simulation() {
        let candidate = Candidate::compile(
            &[RuleSpec {
                id: "auth-header".into(),
                expression: r#"http.header["authorization"] contains "secret""#.into(),
                action: Action::Block(403),
            }],
            &Lists::new(),
            None,
            None,
        )
        .unwrap();
        let samples = vec![sample(
            "s1",
            "/orders",
            "",
            &[("Authorization", "Bearer secret"), ("User-Agent", "ok")],
        )];
        let report = candidate.simulate(&samples);
        assert_eq!(report.blocked, 0);
        assert_eq!(report.allowed, 1);
    }
}
