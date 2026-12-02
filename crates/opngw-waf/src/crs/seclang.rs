use std::collections::BTreeSet;
use std::sync::LazyLock;

use http::{HeaderName, Request, header};
use regex::{Regex, RegexBuilder};
use ring::digest::{SHA256, digest};

use super::{Assessment, ParanoiaLevel, Policy, RuleMatch, Severity};

const MAX_SOURCE: usize = 256 * 1024;
const MAX_RULES: usize = 128;
const OWASP_CRS_4_25_2_PROTOCOL_SHA256: [u8; 32] = [
    0x82, 0xa5, 0x5f, 0xf9, 0xb5, 0x2e, 0x3c, 0x67, 0x06, 0x8c, 0xb2, 0x47, 0xe4, 0x88, 0x7d, 0x5c,
    0x22, 0xfe, 0x3b, 0xf8, 0x88, 0xce, 0x03, 0xb6, 0x92, 0x34, 0x22, 0x71, 0x85, 0xd6, 0xa3, 0xf8,
];
static SYNTAX: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r#"^SecRule\s+(\S+)\s+"([^"]+)"\s+"([^"]+)"$"#));

/// A rejected `SecLang` import, with the line where the directive starts.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("line {line}: {reason}")]
pub struct ImportError {
    /// One-based source line.
    pub line: usize,
    /// Reason the directive cannot be imported.
    pub reason: String,
}

impl ImportError {
    fn new(line: usize, reason: impl Into<String>) -> Self {
        Self {
            line,
            reason: reason.into(),
        }
    }
}

/// A validated, bounded subset of phase-one inbound `SecLang` rules.
#[derive(Debug)]
pub struct RuleSet(Vec<Rule>);

#[derive(Debug)]
struct Rule {
    target: Target,
    condition: Condition,
    metadata: RuleMatch,
}

#[derive(Debug)]
enum Target {
    Method,
    Uri,
    Header(HeaderName),
}

#[derive(Debug)]
enum Condition {
    Equal(String),
    Regex(Regex),
}

impl Condition {
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Equal(expected) => expected == value,
            Self::Regex(regex) => regex.is_match(value),
        }
    }
}

impl Rule {
    fn matches<B>(&self, request: &Request<B>) -> bool {
        let test = |value| self.condition.matches(value);
        match &self.target {
            Target::Method => test(request.method().as_str()),
            Target::Uri => request
                .uri()
                .path_and_query()
                .is_some_and(|uri| test(uri.as_str())),
            Target::Header(name) => request
                .headers()
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(test),
        }
    }
}

impl RuleSet {
    /// Compiles the whole source, accepting blank lines, comments and line continuations.
    ///
    /// # Errors
    /// Rejects unsupported syntax, handlers, targets, invalid regexes and duplicate ids.
    pub fn import(source: &str) -> Result<Self, ImportError> {
        if source.len() > MAX_SOURCE {
            return Err(ImportError::new(1, "SecLang source exceeds 256 KiB"));
        }
        let mut rules = Vec::new();
        let mut ids = BTreeSet::new();
        let mut directive = String::new();
        let mut continuation = None;
        for (index, line) in source.lines().enumerate() {
            let line = line.trim();
            if continuation.is_none() && (line.is_empty() || line.starts_with('#')) {
                continue;
            }
            let start = continuation.unwrap_or(index + 1);
            if let Some(part) = line.strip_suffix('\\') {
                directive.push_str(part);
                continuation = Some(start);
                continue;
            }
            continuation = None;
            directive.push_str(line);
            if rules.len() == MAX_RULES {
                return Err(ImportError::new(start, "at most 128 rules may be imported"));
            }
            let rule =
                parse_rule(directive.trim()).map_err(|reason| ImportError::new(start, reason))?;
            if !ids.insert(rule.metadata.id) {
                return Err(ImportError::new(start, "duplicate rule id"));
            }
            rules.push(rule);
            directive.clear();
        }
        if let Some(start) = continuation {
            return Err(ImportError::new(start, "unterminated line continuation"));
        }
        Ok(Self(rules))
    }

    /// Loads rules 920290 and 920330 from the pinned OWASP CRS v4.25.2 protocol source.
    /// Uses the default severity weights and the route's anomaly policy.
    ///
    /// # Errors
    /// Rejects input that differs from the original protocol enforcement file.
    pub fn import_owasp_crs_4_25_2_protocol_subset(source: &str) -> Result<Self, ImportError> {
        if source.len() > MAX_SOURCE
            || digest(&SHA256, source.as_bytes()).as_ref() != OWASP_CRS_4_25_2_PROTOCOL_SHA256
        {
            return Err(ImportError::new(
                1,
                "expected the original OWASP CRS v4.25.2 REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
            ));
        }
        Ok(Self::owasp_protocol_subset())
    }

    fn owasp_protocol_subset() -> Self {
        Self(
            [
                (header::HOST, 920_290, Severity::Critical),
                (header::USER_AGENT, 920_330, Severity::Notice),
            ]
            .into_iter()
            .map(|(name, id, severity)| Rule {
                target: Target::Header(name),
                condition: Condition::Equal(String::new()),
                metadata: RuleMatch {
                    id,
                    level: ParanoiaLevel::One,
                    severity,
                },
            })
            .collect(),
        )
    }

    /// Evaluates request metadata and scores matches. Request bodies are outside phase one.
    #[must_use]
    pub fn assess<B>(&self, request: &Request<B>, policy: Policy) -> Assessment {
        policy.assess(
            self.0
                .iter()
                .filter(|rule| rule.metadata.level <= policy.paranoia && rule.matches(request))
                .map(|rule| rule.metadata),
        )
    }
}

fn parse_rule(source: &str) -> Result<Rule, String> {
    let parts = SYNTAX
        .as_ref()
        .map_err(|_| "could not compile SecRule syntax")?
        .captures(source)
        .ok_or("expected a SecRule with quoted operator and actions")?;
    let target = match &parts[1] {
        "REQUEST_METHOD" => Target::Method,
        "REQUEST_URI" => Target::Uri,
        value if value.starts_with("REQUEST_HEADERS:") => {
            let name = value.strip_prefix("REQUEST_HEADERS:").unwrap_or_default();
            Target::Header(
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid header name")?,
            )
        }
        _ => return Err("unsupported SecRule target".into()),
    };
    let condition = if let Some(value) = parts[2].strip_prefix("@streq ") {
        Condition::Equal(value.to_owned())
    } else if let Some(value) = parts[2].strip_prefix("@rx ") {
        let regex = RegexBuilder::new(value)
            .size_limit(256 * 1024)
            .build()
            .map_err(|error| format!("invalid @rx expression: {error}"))?;
        Condition::Regex(regex)
    } else {
        return Err("unsupported SecRule operator".into());
    };
    let metadata = metadata(&parts[3])?;
    Ok(Rule {
        target,
        condition,
        metadata,
    })
}

fn metadata(actions: &str) -> Result<RuleMatch, String> {
    let (mut id, mut severity, mut level, mut phase) = (None, None, None, false);
    for action in actions.split(',').map(str::trim) {
        if let Some(value) = action.strip_prefix("id:") {
            let parsed = value
                .parse()
                .ok()
                .filter(|id: &u32| *id != 0)
                .ok_or("invalid rule id")?;
            if id.replace(parsed).is_some() {
                return Err("duplicate id action".into());
            }
        } else if let Some(value) = action.strip_prefix("severity:") {
            let parsed = match value.trim_matches('\'') {
                "CRITICAL" => Severity::Critical,
                "ERROR" => Severity::Error,
                "WARNING" => Severity::Warning,
                "NOTICE" => Severity::Notice,
                _ => return Err("unsupported severity".into()),
            };
            if severity.replace(parsed).is_some() {
                return Err("duplicate severity action".into());
            }
        } else if let Some(value) = action.strip_prefix("tag:'paranoia-level/") {
            let parsed = match value {
                "1'" => ParanoiaLevel::One,
                "2'" => ParanoiaLevel::Two,
                "3'" => ParanoiaLevel::Three,
                "4'" => ParanoiaLevel::Four,
                _ => return Err("invalid paranoia level".into()),
            };
            if level.replace(parsed).is_some() {
                return Err("duplicate paranoia level".into());
            }
        } else if action == "phase:1" && !phase {
            phase = true;
        } else if action != "t:none" {
            return Err(format!("unsupported or duplicate action: {action}"));
        }
    }
    if !phase {
        return Err("phase:1 is required".into());
    }
    Ok(RuleMatch {
        id: id.ok_or("id is required")?,
        level: level.unwrap_or_default(),
        severity: severity.ok_or("severity is required")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_scores_benign_sample_metadata() {
        let rules = RuleSet::import(concat!(
            "# Inventory test\n",
            r#"SecRule REQUEST_METHOD "@streq GET" \"#, "\n",
            r#"  "id:1,phase:1,severity:'NOTICE',t:none""#, "\n",
            r#"SecRule REQUEST_HEADERS:X-Example "@rx ^demo$" "id:2,phase:1,severity:WARNING,tag:'paranoia-level/2'""#,
        )).unwrap();
        let request = Request::builder()
            .uri("/catalog")
            .header("x-example", "demo")
            .header("x-example", "demo")
            .body(())
            .unwrap();
        assert_eq!(rules.assess(&request, Policy::default()).rule_ids, vec![1]);
        let stricter = Policy {
            paranoia: ParanoiaLevel::Two,
            ..Policy::default()
        };
        assert_eq!(
            rules.assess(&request, stricter),
            Assessment {
                score: 5,
                rule_ids: vec![1, 2],
                blocked: true
            }
        );
    }

    #[test]
    fn owasp_protocol_subset_scores_only_present_empty_headers() {
        let rules = RuleSet::owasp_protocol_subset();
        for (headers, ids, score, blocked) in [
            (vec![], vec![], 0, false),
            (
                vec![("host", "example.test"), ("user-agent", "catalog")],
                vec![],
                0,
                false,
            ),
            (vec![("user-agent", "")], vec![920_330], 2, false),
            (vec![("host", "")], vec![920_290], 5, true),
            (
                vec![("host", ""), ("user-agent", ""), ("user-agent", "")],
                vec![920_290, 920_330],
                7,
                true,
            ),
        ] {
            let mut request = Request::builder().uri("/catalog");
            for (name, value) in headers {
                request = request.header(name, value);
            }
            assert_eq!(
                rules.assess(&request.body(()).unwrap(), Policy::default()),
                Assessment {
                    rule_ids: ids,
                    score,
                    blocked
                }
            );
        }
        let altered = "# changed OWASP CRS v4.25.2 source";
        assert!(RuleSet::import_owasp_crs_4_25_2_protocol_subset(altered).is_err());
    }

    #[test]
    fn rejects_unsupported_semantics_and_duplicate_ids() {
        let rule = r#"SecRule REQUEST_URI "@streq /catalog" "id:7,phase:1,severity:NOTICE""#;
        assert_eq!(RuleSet::import("\\").unwrap_err().line, 1);
        let duplicate = format!("{rule}\n{rule}");
        assert_eq!(RuleSet::import(&duplicate).unwrap_err().line, 2);
        for input in [
            rule.replace("phase:1", "phase:2"),
            rule.replace("REQUEST_URI", "REQUEST_BODY"),
            rule.replace("@streq /catalog", "@rx ["),
            rule.replace("severity:NOTICE", "severity:NOTICE,chain"),
            format!("{rule}\nSecInclude other.conf"),
        ] {
            assert!(RuleSet::import(&input).is_err(), "{input}");
        }
    }
}
