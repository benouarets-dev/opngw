//! Custom firewall rules in the gateway (PLAN §5.8, ADR-0019): compiled once per configuration
//! version, evaluated per request in two phases – rules that read `auth.*` fields after
//! authentication, all others before it (they also protect the authentication itself).

use std::collections::HashMap;
use std::sync::Arc;

use http::{HeaderName, HeaderValue};
use opngw_core::firewall::{
    DdosConfig, LeakedCredentialAction, LeakedCredentialsConfig, ListConfig, ResponseAction,
    ResponseInspectionConfig, RuleAction, RuleConfig, ScriptMonitorMode, ScriptMonitoringConfig,
    SequenceAction, SequenceRuleConfig, WafConfig, WafException, WafMode,
};
use opngw_core::ratelimit::{RateKey, RateLimit};
use opngw_waf::expr::{Expression, Lists, Request, ValueExpression};
use opngw_waf::managed::{self, Categories, Target};
use opngw_waf::response::{self, Detectors};

/// When rules run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// After routing and the address/route rate limits, before authentication.
    BeforeAuth,
    /// After authentication (rules that read `auth.*`).
    AfterAuth,
}

#[derive(Debug)]
struct Rule {
    id: Arc<str>,
    action: RuleAction,
    header: Option<(HeaderName, HeaderValue)>,
    expression: Expression,
    /// Rate limit keys (`rate_limit` rules; empty = `ip.src`).
    keys: Vec<ValueExpression>,
    /// Reads `auth.*` (condition or key): runs after authentication.
    after_auth: bool,
}

/// A rate limit a matching `rate_limit` rule asks the gateway to count.
#[derive(Debug, Clone)]
pub struct RateCheck {
    /// Rule id.
    pub rule: Arc<str>,
    /// Limit.
    pub limit: RateLimit,
    /// Counting key (rendered key expressions).
    pub key: String,
}

/// Managed ruleset settings of a tenant.
#[derive(Debug, Clone, Default)]
struct Managed {
    mode: WafMode,
    categories: Categories,
    exceptions: Vec<WafException>,
    spam: opngw_core::firewall::SpamConfig,
    response: ResponseInspectionConfig,
    leaked_credentials: LeakedCredentialsConfig,
    sequences: Vec<(opngw_waf::sequence::Rule, SequenceAction)>,
    script_monitoring: ScriptMonitoringConfig,
    ddos: DdosConfig,
}

fn compile_sequences(
    configs: &[SequenceRuleConfig],
) -> Vec<(opngw_waf::sequence::Rule, SequenceAction)> {
    configs
        .iter()
        .map(|r| {
            (
                opngw_waf::sequence::Rule {
                    id: r.id.clone(),
                    steps: r
                        .steps
                        .iter()
                        .map(|s| opngw_waf::sequence::Step {
                            method: s.method.clone(),
                            path_prefix: s.path_prefix.clone(),
                            status: s.status,
                        })
                        .collect(),
                    window_seconds: r.window_seconds,
                },
                r.action,
            )
        })
        .collect()
}

/// Action the proxy should take after inspecting a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseVerdict {
    /// Forward the original body (findings, if any, were recorded in `monitor` mode).
    Monitor,
    /// Forward the redacted body instead of the upstream body.
    Mask(String),
    /// Drop the upstream body and return 502 Bad Gateway.
    Block,
}

/// Rules of all tenants of one configuration version.
#[derive(Debug, Default)]
pub struct Firewall {
    tenants: HashMap<String, Vec<Rule>>,
    managed: HashMap<String, Managed>,
    /// Tenants with rules that read `ip.country`, `ip.asn` or `ip.as_org`.
    geo: std::collections::HashSet<String>,
    /// Tenants with rules that read `bot.*`.
    bot: std::collections::HashSet<String>,
}

/// A rule that matched (for security events and metrics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Rule id (managed rules: `managed:<id>`).
    pub rule: Arc<str>,
    /// Action name.
    pub action: &'static str,
    /// Where a managed rule matched (parameter name, never its value).
    pub location: Option<String>,
}

/// Result of evaluating the rules of a request so far.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Answer with this status instead of forwarding.
    pub block: Option<u16>,
    /// Headers to add to the request for the target.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// A `skip` rule matched: no further rules.
    pub skipped: bool,
    /// Matched rules.
    pub hits: Vec<Hit>,
    /// Rate limits to count (matching `rate_limit` rules).
    pub rate: Vec<RateCheck>,
    /// Input: the client has a valid clearance, `challenge` rules let it through.
    pub cleared: bool,
    /// A `challenge` rule matched a client without clearance.
    pub challenge: bool,
}

/// Evaluates a route's imported rules using the original request metadata.
pub(crate) fn inspect_crs<B>(
    crs: Option<&crate::router::RouteCrs>,
    request: &http::Request<B>,
    outcome: &mut Outcome,
) {
    let Some(crs) = crs else { return };
    if outcome.skipped || outcome.block.is_some() || outcome.challenge || crs.mode == WafMode::Off {
        return;
    }
    let assessment = crs.rules.assess(request, crs.policy);
    let blocked = assessment.blocked && crs.mode == WafMode::Block;
    outcome
        .hits
        .extend(assessment.rule_ids.into_iter().map(|id| Hit {
            rule: format!("crs:{id}").into(),
            action: if blocked { "block" } else { "log" },
            location: None,
        }));
    if blocked {
        outcome.block = Some(403);
    }
}

impl Firewall {
    /// Compiles the rules of all tenants. Rules that do not compile (the control plane checks them
    /// before deploying, so only a version mismatch can cause this) are left out with an error log.
    #[must_use]
    pub fn build(rules: &[RuleConfig], lists: &[ListConfig], waf: &[WafConfig]) -> Self {
        let managed = waf
            .iter()
            .map(|w| {
                (
                    w.tenant.clone().unwrap_or_default(),
                    Managed {
                        mode: w.mode,
                        categories: Categories::without(&w.disabled),
                        exceptions: w.exceptions.clone(),
                        spam: w.spam.clone(),
                        response: w.response.clone(),
                        leaked_credentials: w.leaked_credentials.clone(),
                        sequences: compile_sequences(&w.sequences),
                        script_monitoring: w.script_monitoring.clone(),
                        ddos: w.ddos.clone(),
                    },
                )
            })
            .collect();
        let mut tenant_lists: HashMap<&str, Lists> = HashMap::new();
        for list in lists {
            tenant_lists
                .entry(list.tenant.as_deref().unwrap_or_default())
                .or_default()
                .insert(list.name.clone(), list.items.clone());
        }
        let empty = Lists::new();
        let mut tenants: HashMap<String, Vec<Rule>> = HashMap::new();
        let mut geo = std::collections::HashSet::new();
        let mut bot = std::collections::HashSet::new();
        for rule in rules {
            let tenant = rule.tenant.clone().unwrap_or_default();
            let lists = tenant_lists.get(tenant.as_str()).unwrap_or(&empty);
            let expression = match Expression::compile(&rule.expression, lists) {
                Ok(expression) => expression,
                Err(err) => {
                    tracing::error!(rule = %rule.id, error = %err, "firewall rule does not compile; left out");
                    continue;
                }
            };
            let header = match &rule.action {
                RuleAction::SetHeader { name, value } => {
                    match (
                        HeaderName::try_from(name.as_str()),
                        HeaderValue::try_from(value.as_str()),
                    ) {
                        (Ok(n), Ok(v)) => Some((n, v)),
                        _ => continue,
                    }
                }
                _ => None,
            };
            let keys = match &rule.action {
                RuleAction::RateLimit { keys, .. } => {
                    match keys
                        .iter()
                        .map(|k| ValueExpression::compile(k))
                        .collect::<Result<Vec<_>, _>>()
                    {
                        Ok(keys) => keys,
                        Err(err) => {
                            tracing::error!(rule = %rule.id, error = %err, "rate limit key does not compile; rule left out");
                            continue;
                        }
                    }
                }
                _ => Vec::new(),
            };
            let after_auth = expression.uses_auth() || keys.iter().any(ValueExpression::uses_auth);
            if expression.uses_geo() || keys.iter().any(ValueExpression::uses_geo) {
                geo.insert(tenant.clone());
            }
            if expression.uses_bot() || keys.iter().any(ValueExpression::uses_bot) {
                bot.insert(tenant.clone());
            }
            tenants.entry(tenant).or_default().push(Rule {
                id: Arc::from(rule.id.as_str()),
                action: rule.action.clone(),
                header,
                expression,
                keys,
                after_auth,
            });
        }
        Self {
            tenants,
            managed,
            geo,
            bot,
        }
    }

    /// Whether rules of the tenant read the bot score or verified crawler.
    #[must_use]
    pub fn needs_bot(&self, tenant: Option<&str>) -> bool {
        self.bot.contains(tenant.unwrap_or_default())
    }

    /// Whether rules of the tenant read the country or network of the client (the gateway only
    /// looks the address up then).
    #[must_use]
    pub fn needs_geo(&self, tenant: Option<&str>) -> bool {
        self.geo.contains(tenant.unwrap_or_default())
    }

    fn managed(&self, tenant: Option<&str>) -> Managed {
        self.managed
            .get(tenant.unwrap_or_default())
            .cloned()
            .unwrap_or_default()
    }

    /// Whether the managed ruleset still has to look at this request (on, nothing skipped or
    /// blocked yet).
    #[must_use]
    pub fn inspects(&self, tenant: Option<&str>, outcome: &Outcome) -> bool {
        !outcome.skipped
            && !outcome.challenge
            && outcome.block.is_none()
            && self
                .managed
                .get(tenant.unwrap_or_default())
                .is_none_or(|m| m.mode != WafMode::Off)
    }

    /// Runs the managed ruleset; findings not covered by an exception become hits, and in block
    /// mode the request is answered with 403.
    pub fn inspect(
        &self,
        tenant: Option<&str>,
        target: &Target<'_>,
        path: &str,
        outcome: &mut Outcome,
    ) {
        if !self.inspects(tenant, outcome) {
            return;
        }
        let managed = self.managed(tenant);
        let findings = managed::inspect(target, managed.categories)
            .into_iter()
            .map(|f| (f.rule, f.location.0))
            .collect();
        self.report(tenant, findings, path, outcome);
    }

    /// Maximum response body size to inspect for `tenant`, or `None` when response inspection is
    /// disabled.
    #[must_use]
    pub fn response_limit(&self, tenant: Option<&str>) -> Option<usize> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        (managed.response.mode != ResponseAction::Off)
            .then(|| managed.response.effective_max_bytes())
    }

    /// Inspects a textual upstream response body for sensitive data and returns the action to
    /// take (`None` when disabled or nothing non-excepted matched). Matched values are never
    /// placed into [`Hit`].
    pub fn inspect_response(
        &self,
        tenant: Option<&str>,
        path: &str,
        body: &str,
        hits: &mut Vec<Hit>,
    ) -> Option<ResponseVerdict> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        if managed.response.mode == ResponseAction::Off {
            return None;
        }
        let detectors = Detectors::without(&managed.response.disabled);
        let inspection = response::inspect(body, detectors);
        let active: Vec<response::Finding> = inspection
            .findings
            .into_iter()
            .filter(|f| {
                !managed
                    .exceptions
                    .iter()
                    .any(|e| e.covers(f.rule, "body", path))
            })
            .collect();
        if active.is_empty() {
            return None;
        }
        let action = match managed.response.mode {
            ResponseAction::Off => return None,
            ResponseAction::Monitor => "log",
            ResponseAction::Mask => "mask",
            ResponseAction::Block => "block",
        };
        let mut seen: Vec<&'static str> = Vec::new();
        for f in &active {
            if !seen.contains(&f.detector) {
                seen.push(f.detector);
                hits.push(Hit {
                    rule: Arc::from(format!("response:{}", f.detector)),
                    action,
                    location: Some("body".into()),
                });
            }
        }
        Some(match managed.response.mode {
            ResponseAction::Off => unreachable!(),
            ResponseAction::Monitor => ResponseVerdict::Monitor,
            ResponseAction::Mask => ResponseVerdict::Mask(response::mask(
                body,
                &active,
                managed.response.effective_mask(),
            )),
            ResponseAction::Block => ResponseVerdict::Block,
        })
    }

    /// Client-side script monitoring config for `tenant`, when enabled (`report_only`).
    #[must_use]
    pub fn script_monitoring(&self, tenant: Option<&str>) -> Option<&ScriptMonitoringConfig> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        (managed.script_monitoring.mode == ScriptMonitorMode::ReportOnly)
            .then_some(&managed.script_monitoring)
    }

    /// Adaptive L7 `DDoS` protection config for `tenant`, when enabled (`monitor` or `mitigate`).
    #[must_use]
    pub fn ddos(&self, tenant: Option<&str>) -> Option<&DdosConfig> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        (!managed.ddos.is_off()).then_some(&managed.ddos)
    }

    /// Whether `tenant` has at least one abuse sequence rule configured.
    #[must_use]
    pub fn has_sequences(&self, tenant: Option<&str>) -> bool {
        self.managed
            .get(tenant.unwrap_or_default())
            .is_some_and(|m| !m.sequences.is_empty())
    }

    /// Evaluates abuse sequence rules for `tenant` against `tracker` for an incoming request.
    #[allow(clippy::too_many_arguments)]
    pub fn check_sequences(
        &self,
        tenant: Option<&str>,
        client: &str,
        now_secs: u64,
        method: &str,
        path: &str,
        tracker: &crate::sequence::SequenceTracker,
        outcome: &mut Outcome,
    ) {
        if outcome.skipped || outcome.block.is_some() || outcome.challenge {
            return;
        }
        let tenant_key = tenant.unwrap_or_default();
        let Some(managed) = self.managed.get(tenant_key) else {
            return;
        };
        if managed.sequences.is_empty() {
            return;
        }
        let rules: Vec<opngw_waf::sequence::Rule> =
            managed.sequences.iter().map(|(r, _)| r.clone()).collect();
        for idx in tracker.check(tenant_key, client, now_secs, method, path, &rules) {
            let (rule, seq_action) = &managed.sequences[idx];
            let exc_rule = format!("sequence.{}", rule.id);
            if managed
                .exceptions
                .iter()
                .any(|e| e.covers(&exc_rule, "sequence", path))
            {
                continue;
            }
            let action = match seq_action {
                SequenceAction::Log => "log",
                SequenceAction::Block => "block",
                SequenceAction::RateLimit => "rate_limit",
            };
            outcome.hits.push(Hit {
                rule: Arc::from(format!("sequence:{}", rule.id)),
                action,
                location: Some("sequence".into()),
            });
            match seq_action {
                SequenceAction::Log => {}
                SequenceAction::Block => {
                    outcome.block = Some(403);
                    return;
                }
                SequenceAction::RateLimit => {
                    outcome.block = Some(429);
                    return;
                }
            }
        }
    }

    /// The leaked-credential settings of the tenant if `path` matches a configured sign-in prefix.
    #[must_use]
    pub fn leaked_credentials(
        &self,
        tenant: Option<&str>,
        path: &str,
    ) -> Option<&LeakedCredentialsConfig> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        managed
            .leaked_credentials
            .matches_path(path)
            .then_some(&managed.leaked_credentials)
    }

    /// Records a leaked-credential match (respecting `leaked_credentials` exceptions), blocks
    /// with 403 in `block` mode, and returns `true` when `flag` mode requests the upstream
    /// `X-Opngw-Leaked-Credential: 1` header.
    pub fn report_leaked_credential(
        &self,
        tenant: Option<&str>,
        location: String,
        path: &str,
        outcome: &mut Outcome,
    ) -> bool {
        let Some(managed) = self.managed.get(tenant.unwrap_or_default()) else {
            return false;
        };
        if managed.leaked_credentials.mode == LeakedCredentialAction::Off
            || managed
                .exceptions
                .iter()
                .any(|e| e.covers("leaked_credentials", &location, path))
        {
            return false;
        }
        let action = match managed.leaked_credentials.mode {
            LeakedCredentialAction::Off => return false,
            LeakedCredentialAction::Monitor => "log",
            LeakedCredentialAction::Flag => "flag",
            LeakedCredentialAction::Block => "block",
        };
        outcome.hits.push(Hit {
            rule: Arc::from("leaked_credential"),
            action,
            location: Some(location),
        });
        if managed.leaked_credentials.mode == LeakedCredentialAction::Block {
            outcome.block = Some(403);
        }
        managed.leaked_credentials.mode == LeakedCredentialAction::Flag
    }

    /// The spam settings of the tenant, if they are on and the request is still inspected.
    #[must_use]
    pub fn spam(
        &self,
        tenant: Option<&str>,
        outcome: &Outcome,
    ) -> Option<opngw_core::firewall::SpamConfig> {
        let managed = self.managed.get(tenant.unwrap_or_default())?;
        (managed.spam.enabled && self.inspects(tenant, outcome)).then(|| managed.spam.clone())
    }

    /// Findings of the managed ruleset or the spam heuristics: those not covered by an exception
    /// become hits (`managed:<rule>`), and in block mode the request is answered with 403.
    pub fn report(
        &self,
        tenant: Option<&str>,
        findings: Vec<(&'static str, String)>,
        path: &str,
        outcome: &mut Outcome,
    ) {
        let managed = self.managed(tenant);
        let block = managed.mode == WafMode::Block;
        for (rule, location) in findings {
            if managed
                .exceptions
                .iter()
                .any(|e| e.covers(rule, &location, path))
            {
                continue;
            }
            outcome.hits.push(Hit {
                rule: Arc::from(format!("managed:{rule}")),
                action: if block { "block" } else { "log" },
                location: Some(location),
            });
            if block {
                outcome.block = Some(403);
            }
        }
    }

    /// Runs the rules of `tenant` for one phase; stops at the first `block` or `skip`.
    pub fn evaluate(
        &self,
        tenant: Option<&str>,
        phase: Phase,
        request: &Request<'_>,
        outcome: &mut Outcome,
    ) {
        if outcome.skipped || outcome.block.is_some() || outcome.challenge {
            return;
        }
        let Some(rules) = self.tenants.get(tenant.unwrap_or_default()) else {
            return;
        };
        for rule in rules {
            if rule.after_auth != (phase == Phase::AfterAuth) {
                continue;
            }
            if !rule.expression.matches(request) {
                continue;
            }
            if let RuleAction::RateLimit {
                requests,
                window_seconds,
                ..
            } = &rule.action
            {
                // Counted by the gateway; only an exceeded limit becomes an event.
                let key = if rule.keys.is_empty() {
                    request.ip.to_string()
                } else {
                    let parts: Vec<String> = rule.keys.iter().map(|k| k.render(request)).collect();
                    parts.join("\u{1f}")
                };
                outcome.rate.push(RateCheck {
                    rule: Arc::clone(&rule.id),
                    limit: RateLimit {
                        key: RateKey::Ip,
                        requests: *requests,
                        window_seconds: *window_seconds,
                    },
                    key,
                });
                continue;
            }
            if rule.action == RuleAction::Challenge && outcome.cleared {
                continue;
            }
            outcome.hits.push(Hit {
                rule: Arc::clone(&rule.id),
                action: rule.action.name(),
                location: None,
            });
            match &rule.action {
                RuleAction::Challenge => {
                    outcome.challenge = true;
                    return;
                }
                RuleAction::Block { status } => {
                    outcome.block = Some(*status);
                    return;
                }
                RuleAction::Skip => {
                    outcome.skipped = true;
                    return;
                }
                RuleAction::Log | RuleAction::RateLimit { .. } => {}
                RuleAction::SetHeader { .. } => {
                    if let Some(header) = &rule.header {
                        outcome.headers.push(header.clone());
                    }
                }
            }
        }
    }

    /// Whether the tenant has `challenge` rules (the gateway then reads the clearance cookie).
    #[must_use]
    pub fn has_challenges(&self, tenant: Option<&str>) -> bool {
        self.tenants
            .get(tenant.unwrap_or_default())
            .is_some_and(|rules| rules.iter().any(|r| r.action == RuleAction::Challenge))
    }

    /// Whether a tenant has rules.
    #[must_use]
    pub fn has_rules(&self, tenant: Option<&str>) -> bool {
        self.tenants.contains_key(tenant.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;

    use super::*;

    fn rule(id: &str, expression: &str, action: RuleAction) -> RuleConfig {
        RuleConfig {
            id: id.into(),
            tenant: Some("t1".into()),
            description: String::new(),
            expression: expression.into(),
            action,
        }
    }

    #[test]
    fn evaluates_in_order_and_phases() {
        let firewall = Firewall::build(
            &[
                rule(
                    "tag",
                    r#"http.path starts_with "/api""#,
                    RuleAction::SetHeader {
                        name: "x-tier".into(),
                        value: "api".into(),
                    },
                ),
                rule("watch", r#"http.method == "DELETE""#, RuleAction::Log),
                rule("office", "ip.src in $office", RuleAction::Skip),
                rule(
                    "admin",
                    r#"http.path starts_with "/api/admin""#,
                    RuleAction::Block { status: 403 },
                ),
                rule(
                    "partner",
                    r#"auth.client_id == "partner""#,
                    RuleAction::Block { status: 451 },
                ),
                rule("broken", "http.pth == 1", RuleAction::Log),
            ],
            &[ListConfig {
                name: "office".into(),
                tenant: Some("t1".into()),
                items: vec!["198.51.100.0/24".into()],
            }],
            &[],
        );
        let headers = HeaderMap::new();
        let request = |ip: &str, path: &'static str| Request {
            ip: ip.parse().unwrap(),
            method: "DELETE",
            host: "a.example",
            path,
            version: "",
            query: "",
            headers: &headers,
            auth: None,
            geo: opngw_waf::expr::Geo::default(),
            bot: opngw_waf::expr::Bot::default(),
            ja4: "",
        };

        let mut outcome = Outcome::default();
        firewall.evaluate(
            Some("t1"),
            Phase::BeforeAuth,
            &request("203.0.113.1", "/api/admin/x"),
            &mut outcome,
        );
        assert_eq!(outcome.block, Some(403));
        let hits: Vec<&str> = outcome.hits.iter().map(|h| &*h.rule).collect();
        assert_eq!(hits, ["tag", "watch", "admin"]);
        assert_eq!(outcome.headers.len(), 1);

        // The office skips the remaining rules, also those after authentication.
        let mut outcome = Outcome::default();
        firewall.evaluate(
            Some("t1"),
            Phase::BeforeAuth,
            &request("198.51.100.9", "/api/admin/x"),
            &mut outcome,
        );
        firewall.evaluate(
            Some("t1"),
            Phase::AfterAuth,
            &request("198.51.100.9", "/api/admin/x"),
            &mut outcome,
        );
        assert_eq!((outcome.block, outcome.skipped), (None, true));

        // auth.* rules only run after authentication.
        let mut partner = request("203.0.113.1", "/api/v1");
        let auth = opngw_waf::expr::Auth {
            method: "oauth",
            subject: "s",
            client_id: "partner",
            key_id: "",
        };
        partner.auth = Some(auth);
        let mut outcome = Outcome::default();
        firewall.evaluate(Some("t1"), Phase::BeforeAuth, &partner, &mut outcome);
        assert_eq!(outcome.block, None);
        firewall.evaluate(Some("t1"), Phase::AfterAuth, &partner, &mut outcome);
        assert_eq!(outcome.block, Some(451));

        // Other tenants are not affected; the broken rule was left out.
        let mut outcome = Outcome::default();
        firewall.evaluate(
            Some("t2"),
            Phase::BeforeAuth,
            &request("203.0.113.1", "/api/admin"),
            &mut outcome,
        );
        assert_eq!(outcome.hits, Vec::new());
        assert_eq!(firewall.tenants["t1"].len(), 5);
    }

    #[test]
    fn managed_rules_respect_mode_and_exceptions() {
        let waf = |mode, exceptions| WafConfig {
            tenant: Some("t1".into()),
            mode,
            disabled: vec![],
            exceptions,
            spam: opngw_core::firewall::SpamConfig::default(),
            response: ResponseInspectionConfig::default(),
            leaked_credentials: LeakedCredentialsConfig::default(),
            sequences: vec![],
            script_monitoring: ScriptMonitoringConfig::default(),
            ddos: DdosConfig::default(),
        };
        let headers = http::HeaderMap::new();
        let target = Target {
            path: "/search",
            query: "q=1%27%20OR%20%271%27%3D%271&next=http%3A%2F%2F127.0.0.1%2F",
            headers: &headers,
            body: None,
        };
        // Monitor (also the default without settings): hits, no block.
        for firewall in [
            Firewall::default(),
            Firewall::build(&[], &[], &[waf(WafMode::Monitor, vec![])]),
        ] {
            let mut outcome = Outcome::default();
            firewall.inspect(Some("t1"), &target, "/search", &mut outcome);
            assert_eq!(outcome.block, None);
            assert_eq!(outcome.hits.len(), 2);
            assert_eq!(outcome.hits[0].location.as_deref(), Some("arg:q"));
        }
        // Block, with an exception for SQLi in arg:q under /search: only the SSRF finding blocks.
        let exception = WafException {
            rule: "sqli".into(),
            path_prefix: Some("/search".into()),
            location: Some("arg:q".into()),
        };
        let firewall = Firewall::build(&[], &[], &[waf(WafMode::Block, vec![exception])]);
        let mut outcome = Outcome::default();
        firewall.inspect(Some("t1"), &target, "/search", &mut outcome);
        assert_eq!(outcome.block, Some(403));
        let rules: Vec<&str> = outcome.hits.iter().map(|h| &*h.rule).collect();
        assert_eq!(rules, ["managed:ssrf.internal"]);
        // Off: nothing.
        let firewall = Firewall::build(&[], &[], &[waf(WafMode::Off, vec![])]);
        let mut outcome = Outcome::default();
        firewall.inspect(Some("t1"), &target, "/search", &mut outcome);
        assert_eq!(outcome.hits, Vec::new());
    }

    #[test]
    fn response_inspection_masks_blocks_monitors_and_respects_exceptions() {
        let card = ["4532", "0151", "1283", "0366"].join("-");
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join(".");
        let body = format!(r#"{{"card":"{card}","token":"{jwt}"}}"#);
        let build = |mode, exceptions| {
            Firewall::build(
                &[],
                &[],
                &[WafConfig {
                    tenant: Some("t1".into()),
                    mode: WafMode::Off,
                    disabled: vec![],
                    exceptions,
                    spam: opngw_core::firewall::SpamConfig::default(),
                    response: ResponseInspectionConfig {
                        mode,
                        disabled: vec![],
                        max_body_bytes: 0,
                        mask: String::new(),
                    },
                    leaked_credentials: LeakedCredentialsConfig::default(),
                    sequences: vec![],
                    script_monitoring: ScriptMonitoringConfig::default(),
                    ddos: DdosConfig::default(),
                }],
            )
        };

        // Mask mode with exception for JWT under /oauth/token masks only the card.
        let fw = build(
            ResponseAction::Mask,
            vec![WafException {
                rule: "response.jwt".into(),
                path_prefix: Some("/oauth/token".into()),
                location: Some("body".into()),
            }],
        );
        let mut hits = Vec::new();
        let verdict = fw.inspect_response(Some("t1"), "/oauth/token", &body, &mut hits);
        let Some(ResponseVerdict::Mask(masked)) = verdict else {
            panic!("expected Mask verdict, got {verdict:?}");
        };
        assert!(!masked.contains(&card));
        assert!(masked.contains(&jwt));
        assert_eq!(hits.len(), 1);
        assert_eq!(&*hits[0].rule, "response:credit_card");
        assert_eq!(hits[0].action, "mask");

        // Block mode rejects with Block verdict.
        let fw = build(ResponseAction::Block, vec![]);
        let mut hits = Vec::new();
        assert_eq!(
            fw.inspect_response(Some("t1"), "/orders", &body, &mut hits),
            Some(ResponseVerdict::Block)
        );
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.action == "block"));

        // Monitor mode records log hits without mutating.
        let fw = build(ResponseAction::Monitor, vec![]);
        let mut hits = Vec::new();
        assert_eq!(
            fw.inspect_response(Some("t1"), "/orders", &body, &mut hits),
            Some(ResponseVerdict::Monitor)
        );
        assert!(hits.iter().all(|h| h.action == "log"));
    }
}
