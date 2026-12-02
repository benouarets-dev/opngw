//! Custom firewall rules and named lists of a tenant (PLAN §5.8, ADR-0019). The expressions are
//! compiled and type-checked by `opngw-waf`; this module only holds the configuration.

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

/// Upper bound of rules per tenant.
pub const MAX_RULES: usize = 200;
/// Upper bound of lists per tenant.
pub const MAX_LISTS: usize = 50;
/// Upper bound of items per list.
pub const MAX_LIST_ITEMS: usize = 10_000;

/// A custom rule: if the expression matches, the action applies. Rules run in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// Id (in snapshots: the rule id of the control plane).
    pub id: String,
    /// Owning tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Shown in security events.
    #[serde(default)]
    pub description: String,
    /// Condition (ADR-0019).
    pub expression: String,
    /// What happens on a match.
    pub action: RuleAction,
}

/// Action of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleAction {
    /// Answer with `status` (4xx/5xx) without forwarding.
    Block {
        /// Status code.
        #[serde(default = "default_block_status")]
        status: u16,
    },
    /// Record a security event and continue (monitor mode).
    Log,
    /// Stop evaluating further rules for this request.
    Skip,
    /// Browsers solve a proof of work once (clearance cookie, 30 minutes); other clients get
    /// 403 until they have one.
    Challenge,
    /// Add a header to the request sent to the target and continue.
    SetHeader {
        /// Header name.
        name: String,
        /// Header value.
        value: String,
    },
    /// Count matching requests per key (sliding window); above the limit answer 429.
    RateLimit {
        /// Allowed requests per window.
        requests: u32,
        /// Window length in seconds.
        window_seconds: u32,
        /// Value expressions forming the key (default `ip.src`), e.g. `http.arg["user"]`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        keys: Vec<String>,
    },
}

const fn default_block_status() -> u16 {
    403
}

impl RuleAction {
    /// Name for events and metrics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Block { .. } => "block",
            Self::Log => "log",
            Self::Skip => "skip",
            Self::Challenge => "challenge",
            Self::SetHeader { .. } => "set_header",
            Self::RateLimit { .. } => "rate_limit",
        }
    }
}

/// A named list (`$name` in expressions), e.g. IP addresses and networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    /// Name, unique per tenant (`a-z`, `0-9`, `_`).
    pub name: String,
    /// Owning tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Items.
    pub items: Vec<String>,
}

/// Checks everything about rules and lists except the expressions themselves.
///
/// # Errors
///
/// Returns the first problem.
pub fn validate(rules: &[RuleConfig], lists: &[ListConfig]) -> Result<(), ConfigError> {
    let invalid = |m: String| Err(ConfigError::Invalid(m));
    if rules.len() > MAX_RULES {
        return invalid(format!("at most {MAX_RULES} rules per tenant"));
    }
    if lists.len() > MAX_LISTS {
        return invalid(format!("at most {MAX_LISTS} lists per tenant"));
    }
    for rule in rules {
        if rule.id.is_empty() || rule.description.chars().count() > 200 {
            return invalid(format!(
                "rule {:?}: id required, description at most 200 characters",
                rule.id
            ));
        }
        match &rule.action {
            RuleAction::RateLimit {
                requests,
                window_seconds,
                keys,
            } => {
                if *requests == 0
                    || *requests > crate::ratelimit::MAX_REQUESTS
                    || *window_seconds == 0
                    || *window_seconds > crate::ratelimit::MAX_WINDOW_SECONDS
                    || keys.len() > 4
                    || keys.iter().any(|k| k.trim().is_empty() || k.len() > 200)
                {
                    return invalid(format!(
                        "rule {:?}: rate limit needs 1–{} requests per 1–{} s and at most 4 keys",
                        rule.id,
                        crate::ratelimit::MAX_REQUESTS,
                        crate::ratelimit::MAX_WINDOW_SECONDS
                    ));
                }
            }
            RuleAction::Block { status } if !(400..=599).contains(status) => {
                return invalid(format!("rule {:?}: block status must be 400–599", rule.id));
            }
            RuleAction::SetHeader { name, value } => {
                let name_ok = !name.is_empty()
                    && name.len() <= 100
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                let reserved = [
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "x-opngw-identity",
                ]
                .contains(&name.to_ascii_lowercase().as_str());
                if !name_ok
                    || reserved
                    || value.len() > 1000
                    || value.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return invalid(format!(
                        "rule {:?}: header name must be a-z, 0-9 and '-' (not a hop-by-hop or identity header), value printable",
                        rule.id
                    ));
                }
            }
            _ => {}
        }
    }
    let mut names = std::collections::HashSet::new();
    for list in lists {
        let name_ok = !list.name.is_empty()
            && list.name.len() <= 64
            && list
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !name_ok || !names.insert((list.tenant.as_deref(), list.name.as_str())) {
            return invalid(format!(
                "list {:?}: name must be unique, a-z, 0-9 and '_'",
                list.name
            ));
        }
        if list.items.len() > MAX_LIST_ITEMS
            || list.items.iter().any(|i| i.is_empty() || i.len() > 256)
        {
            return invalid(format!(
                "list {:?}: at most {MAX_LIST_ITEMS} items of 1–256 characters",
                list.name
            ));
        }
    }
    Ok(())
}

/// Managed ruleset settings of a tenant (PLAN §5.8). Without settings a tenant runs in
/// [`WafMode::Monitor`]: findings are recorded, nothing is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    /// Owning tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// What happens on a finding.
    pub mode: WafMode,
    /// Disabled categories (`sqli`, `xss`, `cmdi`, `lfi`, `ssrf`, `protocol`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
    /// Findings that are ignored (false positives).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<WafException>,
    /// Spam heuristics for request bodies (off unless enabled).
    #[serde(default, skip_serializing_if = "SpamConfig::is_off")]
    pub spam: SpamConfig,
    /// Response inspection for sensitive data detection and masking (off unless enabled).
    #[serde(default, skip_serializing_if = "ResponseInspectionConfig::is_off")]
    pub response: ResponseInspectionConfig,
    /// Leaked-credential checks for sign-in endpoints against local hash lists (off unless enabled).
    #[serde(default, skip_serializing_if = "LeakedCredentialsConfig::is_off")]
    pub leaked_credentials: LeakedCredentialsConfig,
    /// Multi-step abuse sequence detection rules (empty = disabled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequences: Vec<SequenceRuleConfig>,
    /// Client-side script monitoring: CSP report-only injection and script inventory (off by default).
    #[serde(default, skip_serializing_if = "ScriptMonitoringConfig::is_off")]
    pub script_monitoring: ScriptMonitoringConfig,
    /// Adaptive L7 `DDoS` mitigation at edge and gateway (off by default, M12).
    #[serde(default, skip_serializing_if = "DdosConfig::is_off")]
    pub ddos: DdosConfig,
}

/// Enforcement mode for adaptive L7 `DDoS` mitigation (PLAN §9.1, M12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdosMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Detect surges against the EWMA baseline and log metrics/events without blocking.
    Monitor,
    /// Adaptively challenge or shed excess traffic during detected surges.
    Mitigate,
}

/// Mitigation action applied to abusive bursts during an active L7 `DDoS` surge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdosAction {
    /// Serve an elevated proof-of-work challenge to browsers (non-browsers get 429).
    #[default]
    Challenge,
    /// Immediately shed excess burst traffic with 429 Too Many Requests.
    Block,
}

/// Adaptive L7 `DDoS` protection settings of a tenant (edge + gateway, M12).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DdosConfig {
    /// `off`, `monitor`, or `mitigate`.
    pub mode: DdosMode,
    /// Multiplier over the EWMA baseline that triggers surge mitigation (2–20, default 3).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub sensitivity: u32,
    /// Minimum requests per 10-second window before adaptive mitigation can activate
    /// (5–100 000, default 50).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub trigger_requests: u32,
    /// Per-client request cap per 10-second window during an active surge (1–10 000, default 20).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub client_burst_limit: u32,
    /// Action during a surge: `challenge` (default) or `block`.
    pub action: DdosAction,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl DdosConfig {
    /// Whether adaptive `DDoS` mitigation is disabled (default).
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self.mode, DdosMode::Off)
    }

    /// Surge multiplier over the EWMA baseline (default 3).
    #[must_use]
    pub const fn effective_sensitivity(&self) -> u32 {
        if self.sensitivity == 0 {
            3
        } else {
            self.sensitivity
        }
    }

    /// Minimum requests per 10 s window to enter surge mode (default 50).
    #[must_use]
    pub const fn effective_trigger_requests(&self) -> u32 {
        if self.trigger_requests == 0 {
            50
        } else {
            self.trigger_requests
        }
    }

    /// Per-client cap per 10 s window during an active surge (default 20).
    #[must_use]
    pub const fn effective_client_burst_limit(&self) -> u32 {
        if self.client_burst_limit == 0 {
            20
        } else {
            self.client_burst_limit
        }
    }
}

/// Mode for client-side script monitoring (PLAN §9.1 Page Shield counterpart, M11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptMonitorMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Injects `Content-Security-Policy-Report-Only` on HTML responses, collects browser CSP
    /// violation reports at `/.well-known/opngw/csp-report`, and maintains a script inventory.
    ReportOnly,
}

/// Client-side script monitoring settings (PLAN §9.1, M11). Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScriptMonitoringConfig {
    /// `off` or `report_only`.
    pub mode: ScriptMonitorMode,
    /// Approved script sources (e.g. `["self", "https://cdn.example.com", "*.stripe.com"]`).
    /// Used for `Content-Security-Policy-Report-Only` and to flag unapproved scripts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sources: Vec<String>,
}

impl ScriptMonitoringConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_off(&self) -> bool {
        *self == Self::default()
    }
}

/// Action when an abuse sequence rule matches a client's recent request trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SequenceAction {
    /// Record a security event (`sequence:<id>`) and allow the request.
    #[default]
    Log,
    /// Reject the triggering request with 403 (`blocked`) and record a security event.
    Block,
    /// Reject the triggering request with 429 (`rate_limited`) and record a security event.
    RateLimit,
}

/// One ordered step in a multi-request abuse sequence rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceStep {
    /// HTTP method (`GET`, `POST`, …; empty or `*` matches any method).
    #[serde(default)]
    pub method: String,
    /// Path prefix (starts with `/`, e.g. `/auth/login`).
    pub path_prefix: String,
    /// Optional HTTP status required on prior completed steps (`None` = any status).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// Multi-step abuse sequence detection rule (PLAN §5.8, M11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceRuleConfig {
    /// Unique rule identifier (`a-z`, `0-9`, `-`, `_`, 1–64 chars).
    pub id: String,
    /// Ordered steps (2–8 steps) forming the abusive sequence.
    pub steps: Vec<SequenceStep>,
    /// Sliding window length in seconds (1–3600).
    pub window_seconds: u32,
    /// Action taken on the final triggering request (`log`, `block` or `rate_limit`).
    #[serde(default)]
    pub action: SequenceAction,
}

/// Action when a sign-in request submits a password present in the gateway's local leaked-hash list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakedCredentialAction {
    /// Disabled (default).
    #[default]
    Off,
    /// Record a security event (`leaked_credential`) and forward unchanged.
    Monitor,
    /// Add `X-Opngw-Leaked-Credential: 1` for the upstream sign-in app and record a security event.
    Flag,
    /// Reject the sign-in request with 403 (`blocked`) and record a security event.
    Block,
}

/// Leaked-credential checks for sign-in endpoints against local hash lists (PLAN §5.8, M11).
/// Off by default; never makes third-party network calls per request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LeakedCredentialsConfig {
    /// `off`, `monitor`, `flag` or `block`.
    pub mode: LeakedCredentialAction,
    /// Sign-in path prefixes to inspect (required when `mode != off`, max 50, each starting with `/`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Form or JSON field names containing passwords (empty = built-in defaults).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl LeakedCredentialsConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_off(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `path` matches one of the configured sign-in prefixes.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        self.mode != LeakedCredentialAction::Off
            && self.paths.iter().any(|p| path.starts_with(p.as_str()))
    }
}

/// Built-in sensitive data detectors for response inspection (PLAN §5.8, M11).
pub const RESPONSE_DETECTORS: [&str; 6] = [
    "credit_card",
    "iban",
    "private_key",
    "credential",
    "jwt",
    "stack_trace",
];

/// Default maximum response body size inspected (256 KiB).
pub const DEFAULT_RESPONSE_MAX_BYTES: usize = 256 * 1024;
/// Upper bound of `response.max_body_bytes` (1 MiB).
pub const MAX_RESPONSE_MAX_BYTES: usize = 1024 * 1024;
/// Default replacement text used in [`ResponseAction::Mask`] mode.
pub const DEFAULT_RESPONSE_MASK: &str = "[REDACTED]";

/// Action when response inspection detects sensitive data in an upstream response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    /// Disabled: responses are streamed without inspection.
    #[default]
    Off,
    /// Record a security event (`response:<detector>`) and forward the response unchanged.
    Monitor,
    /// Replace sensitive matches with the configured mask, record a security event, and forward.
    Mask,
    /// Drop the upstream response and answer with 502 Bad Gateway, recording a security event.
    Block,
}

/// Response inspection settings (PLAN §5.8, M11): detects and masks or blocks sensitive data
/// leaked by upstream targets. Off by default so responses stream untouched unless opted in.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResponseInspectionConfig {
    /// `off`, `monitor`, `mask` or `block`.
    pub mode: ResponseAction,
    /// Disabled detectors (`credit_card`, `iban`, `private_key`, `credential`, `jwt`, `stack_trace`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
    /// Maximum response body size in bytes to buffer and inspect (`0` = 256 KiB default, max 1 MiB).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub max_body_bytes: usize,
    /// Replacement token in `mask` mode (empty = `[REDACTED]`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mask: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl ResponseInspectionConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_off(&self) -> bool {
        *self == Self::default()
    }

    /// Effective body inspection limit in bytes.
    #[must_use]
    pub const fn effective_max_bytes(&self) -> usize {
        if self.max_body_bytes == 0 {
            DEFAULT_RESPONSE_MAX_BYTES
        } else {
            self.max_body_bytes
        }
    }

    /// Effective replacement string in `mask` mode.
    #[must_use]
    pub fn effective_mask(&self) -> &str {
        if self.mask.is_empty() {
            DEFAULT_RESPONSE_MASK
        } else {
            &self.mask
        }
    }
}

/// Spam heuristics (PLAN §5.6) on form and JSON bodies, reported and blocked like the managed
/// ruleset (rules `spam.honeypot`, `spam.duplicate`, `spam.burst`, `spam.reputation`). Off by
/// default: API clients often send identical bodies on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SpamConfig {
    /// Turns the heuristics on.
    pub enabled: bool,
    /// Form or top-level JSON fields hidden from people (honeypots): a value means a bot.
    pub honeypots: Vec<String>,
    /// The same body to the same path more often than this within 10 minutes (0 = off).
    pub duplicates: u32,
    /// Bodies of one client per minute above this (0 = off).
    pub bursts: u32,
}

impl SpamConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_off(&self) -> bool {
        *self == Self::default()
    }
}

/// Mode of the managed ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    /// Not inspected.
    Off,
    /// Findings are recorded as security events only.
    #[default]
    Monitor,
    /// Requests with a finding are answered with 403.
    Block,
}

/// Ignores findings of a rule (or a whole category), optionally only below a path and in one
/// location (`arg:q`, `cookie:x`, `header:user-agent`, `body:comment`, `path`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafException {
    /// Rule id (`sqli.union`) or category (`sqli`).
    pub rule: String,
    /// Path prefix the exception is limited to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Location the exception is limited to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl WafException {
    /// Whether the exception covers a finding of `rule` at `location` for `path`.
    #[must_use]
    pub fn covers(&self, rule: &str, location: &str, path: &str) -> bool {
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

/// Upper bound of exceptions per tenant.
pub const MAX_EXCEPTIONS: usize = 200;

/// Checks managed ruleset settings.
///
/// # Errors
///
/// Returns the first problem.
pub fn validate_waf(waf: &WafConfig) -> Result<(), ConfigError> {
    const CATEGORIES: [&str; 6] = ["sqli", "xss", "cmdi", "lfi", "ssrf", "protocol"];
    let invalid = |m: String| Err(ConfigError::Invalid(m));
    if let Some(c) = waf
        .disabled
        .iter()
        .find(|c| !CATEGORIES.contains(&c.as_str()))
    {
        return invalid(format!(
            "unknown category {c:?} (one of {})",
            CATEGORIES.join(", ")
        ));
    }
    let spam = &waf.spam;
    if spam.honeypots.len() > 20
        || spam
            .honeypots
            .iter()
            .any(|h| h.trim().is_empty() || h.len() > 100)
        || spam.duplicates > 1000
        || spam.bursts > 10_000
    {
        return invalid(
            "spam: at most 20 honeypot fields of 1–100 characters, duplicates ≤ 1000, bursts ≤ 10000"
                .to_owned(),
        );
    }
    validate_response_inspection(&waf.response)?;
    validate_leaked_credentials(&waf.leaked_credentials)?;
    validate_sequences(&waf.sequences)?;
    validate_script_monitoring(&waf.script_monitoring)?;
    validate_ddos(&waf.ddos)?;
    if waf.exceptions.len() > MAX_EXCEPTIONS {
        return invalid(format!("at most {MAX_EXCEPTIONS} exceptions"));
    }
    for e in &waf.exceptions {
        let category = e.rule.split('.').next().unwrap_or_default();
        if !(CATEGORIES.contains(&category)
            || category == "spam"
            || category == "response"
            || category == "leaked_credentials"
            || category == "sequence"
            || category == "script")
            || e.rule.len() > 64
        {
            return invalid(format!("exception for unknown rule {:?}", e.rule));
        }
        if e.path_prefix
            .as_deref()
            .is_some_and(|p| !p.starts_with('/') || p.len() > 512)
            || e.location
                .as_deref()
                .is_some_and(|l| l.is_empty() || l.len() > 200)
        {
            return invalid(format!(
                "exception for {:?}: path must start with / and location must be short",
                e.rule
            ));
        }
    }
    Ok(())
}

fn validate_response_inspection(response: &ResponseInspectionConfig) -> Result<(), ConfigError> {
    if let Some(d) = response
        .disabled
        .iter()
        .find(|d| !RESPONSE_DETECTORS.contains(&d.as_str()))
    {
        return Err(ConfigError::Invalid(format!(
            "response: unknown detector {d:?} (one of {})",
            RESPONSE_DETECTORS.join(", ")
        )));
    }
    if response.max_body_bytes > MAX_RESPONSE_MAX_BYTES {
        return Err(ConfigError::Invalid(format!(
            "response: max_body_bytes must be at most {MAX_RESPONSE_MAX_BYTES}"
        )));
    }
    if response.mask.len() > 64
        || response
            .mask
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) || matches!(b, b'"' | b'\\' | b'<' | b'>'))
    {
        return Err(ConfigError::Invalid(
            "response: mask must be at most 64 printable ASCII characters without quotes, backslashes or angle brackets"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_leaked_credentials(leaked: &LeakedCredentialsConfig) -> Result<(), ConfigError> {
    if leaked.mode != LeakedCredentialAction::Off && leaked.paths.is_empty() {
        return Err(ConfigError::Invalid(
            "leaked_credentials: at least one path prefix is required".to_owned(),
        ));
    }
    if leaked.paths.len() > 50
        || leaked.paths.iter().any(|p| {
            !p.starts_with('/') || p.len() > 256 || p.bytes().any(|b| b <= 0x20 || b == 0x7f)
        })
    {
        return Err(ConfigError::Invalid(
            "leaked_credentials: at most 50 path prefixes starting with / (no whitespace)"
                .to_owned(),
        ));
    }
    if leaked.fields.len() > 20
        || leaked
            .fields
            .iter()
            .any(|f| f.trim().is_empty() || f.len() > 100)
    {
        return Err(ConfigError::Invalid(
            "leaked_credentials: at most 20 field names of 1–100 characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_sequences(sequences: &[SequenceRuleConfig]) -> Result<(), ConfigError> {
    if sequences.len() > 50 {
        return Err(ConfigError::Invalid(
            "sequences: at most 50 abuse sequence rules per tenant".to_owned(),
        ));
    }
    let mut ids = std::collections::HashSet::new();
    for rule in sequences {
        let id_ok = !rule.id.is_empty()
            && rule.id.len() <= 64
            && rule
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !id_ok || !ids.insert(rule.id.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "sequences: rule id {:?} must be unique, 1–64 chars (a-z, 0-9, '-', '_')",
                rule.id
            )));
        }
        if !(2..=8).contains(&rule.steps.len()) {
            return Err(ConfigError::Invalid(format!(
                "sequences {:?}: must have between 2 and 8 steps",
                rule.id
            )));
        }
        if !(1..=3600).contains(&rule.window_seconds) {
            return Err(ConfigError::Invalid(format!(
                "sequences {:?}: window_seconds must be between 1 and 3600",
                rule.id
            )));
        }
        for step in &rule.steps {
            let method_ok = step.method.is_empty()
                || step.method == "*"
                || (step.method.len() <= 16
                    && step.method.bytes().all(|b| b.is_ascii_alphabetic()));
            let path_ok = step.path_prefix.starts_with('/')
                && step.path_prefix.len() <= 256
                && !step.path_prefix.bytes().any(|b| b <= 0x20 || b == 0x7f);
            let status_ok = step.status.is_none_or(|s| (100..=599).contains(&s));
            if !method_ok || !path_ok || !status_ok {
                return Err(ConfigError::Invalid(format!(
                    "sequences {:?}: invalid step (method {:?}, path_prefix {:?})",
                    rule.id, step.method, step.path_prefix
                )));
            }
        }
    }
    Ok(())
}

fn validate_script_monitoring(cfg: &ScriptMonitoringConfig) -> Result<(), ConfigError> {
    if cfg.allowed_sources.len() > 100
        || cfg.allowed_sources.iter().any(|s| {
            let trimmed = s.trim();
            trimmed.is_empty()
                || trimmed.len() > 256
                || trimmed.bytes().any(|b| {
                    !(0x21..=0x7e).contains(&b) || matches!(b, b';' | b',' | b'"' | b'\\' | b'<')
                })
        })
    {
        return Err(ConfigError::Invalid(
            "script_monitoring: at most 100 allowed_sources of 1–256 safe CSP source characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_ddos(cfg: &DdosConfig) -> Result<(), ConfigError> {
    if cfg.sensitivity != 0 && !(2..=20).contains(&cfg.sensitivity) {
        return Err(ConfigError::Invalid(
            "ddos: sensitivity must be between 2 and 20".to_owned(),
        ));
    }
    if cfg.trigger_requests != 0 && !(5..=100_000).contains(&cfg.trigger_requests) {
        return Err(ConfigError::Invalid(
            "ddos: trigger_requests must be between 5 and 100000".to_owned(),
        ));
    }
    if cfg.client_burst_limit != 0 && !(1..=10_000).contains(&cfg.client_burst_limit) {
        return Err(ConfigError::Invalid(
            "ddos: client_burst_limit must be between 1 and 10000".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exceptions_match_rule_path_and_location() {
        let e = WafException {
            rule: "sqli".into(),
            path_prefix: Some("/search".into()),
            location: Some("arg:q".into()),
        };
        assert!(e.covers("sqli.union", "arg:q", "/search/all"));
        assert!(
            !e.covers("sqlite.x", "arg:q", "/search"),
            "prefix of another category"
        );
        assert!(!e.covers("sqli.union", "arg:other", "/search"));
        assert!(!e.covers("sqli.union", "arg:q", "/admin"));
        let any = WafException {
            rule: "xss.url".into(),
            path_prefix: None,
            location: None,
        };
        assert!(any.covers("xss.url", "header:referer", "/x"));
        assert!(!any.covers("xss.script", "header:referer", "/x"));
        let bad = WafConfig {
            tenant: None,
            mode: WafMode::Block,
            disabled: vec!["rce".into()],
            exceptions: vec![],
            spam: SpamConfig::default(),
            response: ResponseInspectionConfig::default(),
            leaked_credentials: LeakedCredentialsConfig::default(),
            sequences: vec![],
            script_monitoring: ScriptMonitoringConfig::default(),
            ddos: DdosConfig::default(),
        };
        assert!(validate_waf(&bad).is_err());

        let good_response = WafConfig {
            tenant: None,
            mode: WafMode::Monitor,
            disabled: vec![],
            exceptions: vec![WafException {
                rule: "response.jwt".into(),
                path_prefix: Some("/oauth/token".into()),
                location: Some("body".into()),
            }],
            spam: SpamConfig::default(),
            response: ResponseInspectionConfig {
                mode: ResponseAction::Mask,
                disabled: vec!["stack_trace".into()],
                max_body_bytes: 65_536,
                mask: "[MASKED]".into(),
            },
            leaked_credentials: LeakedCredentialsConfig {
                mode: LeakedCredentialAction::Flag,
                paths: vec!["/login".into()],
                fields: vec!["password".into()],
            },
            sequences: vec![SequenceRuleConfig {
                id: "login-then-export".into(),
                steps: vec![
                    SequenceStep {
                        method: "POST".into(),
                        path_prefix: "/login".into(),
                        status: Some(401),
                    },
                    SequenceStep {
                        method: "GET".into(),
                        path_prefix: "/export".into(),
                        status: None,
                    },
                ],
                window_seconds: 60,
                action: SequenceAction::Block,
            }],
            script_monitoring: ScriptMonitoringConfig {
                mode: ScriptMonitorMode::ReportOnly,
                allowed_sources: vec!["self".into(), "https://cdn.example.com".into()],
            },
            ddos: DdosConfig {
                mode: DdosMode::Mitigate,
                sensitivity: 4,
                trigger_requests: 100,
                client_burst_limit: 25,
                action: DdosAction::Challenge,
            },
        };
        assert!(validate_waf(&good_response).is_ok());

        let mut bad_ddos = good_response.clone();
        bad_ddos.ddos.sensitivity = 1;
        assert!(validate_waf(&bad_ddos).is_err());

        let mut bad_leaked = good_response.clone();
        bad_leaked.leaked_credentials.paths.clear();
        assert!(validate_waf(&bad_leaked).is_err());

        let mut bad_detector = good_response.clone();
        bad_detector.response.disabled = vec!["ssn".into()];
        assert!(validate_waf(&bad_detector).is_err());

        let mut bad_mask = good_response;
        bad_mask.response.mask = r#""broken""#.into();
        assert!(validate_waf(&bad_mask).is_err());
    }
}

/// Request validation of an API against its OpenAPI document (positive security).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaConfig {
    /// Id (in snapshots: the API id); routes refer to it.
    pub id: String,
    /// Owning tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// `monitor` records violations, `block` answers them with 400.
    pub mode: WafMode,
    /// The OpenAPI 3.x document (JSON).
    pub document: serde_json::Value,
}
