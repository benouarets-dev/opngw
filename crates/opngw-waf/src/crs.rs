//! Inbound anomaly scoring for imported OWASP Core Rule Set rules.

mod seclang;

pub use seclang::{ImportError, RuleSet};

/// CRS paranoia level, in increasing order of strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ParanoiaLevel {
    /// Default rules.
    #[default]
    One,
    /// Additional rules.
    Two,
    /// Stricter rules.
    Three,
    /// Strictest rules.
    Four,
}

/// Rule severity and its default CRS anomaly score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Five points.
    Critical,
    /// Four points.
    Error,
    /// Three points.
    Warning,
    /// Two points.
    Notice,
}

impl Severity {
    /// Default severity weight.
    #[must_use]
    pub const fn score(self) -> u16 {
        match self {
            Self::Critical => 5,
            Self::Error => 4,
            Self::Warning => 3,
            Self::Notice => 2,
        }
    }
}

/// One contribution per matched rule, regardless of how many values it matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMatch {
    /// Stable numeric id in the imported ruleset.
    pub id: u32,
    /// Level at which this rule becomes active.
    pub level: ParanoiaLevel,
    /// Severity of the rule.
    pub severity: Severity,
}

/// Scoring policy for one inbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Highest level whose matches contribute to the decision.
    pub paranoia: ParanoiaLevel,
    /// Score at or above which the request should be blocked.
    pub threshold: std::num::NonZeroU16,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            paranoia: ParanoiaLevel::One,
            threshold: std::num::NonZeroU16::new(5).unwrap_or(std::num::NonZeroU16::MIN),
        }
    }
}

/// Result of scoring a request. It retains identifiers only, with no matched request values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// Sum of enabled rule scores.
    pub score: u16,
    /// Unique contributing rule ids in ascending order.
    pub rule_ids: Vec<u32>,
    /// Whether the score reached the configured threshold.
    pub blocked: bool,
}

impl Policy {
    /// Scores the matched rules at enabled levels. Duplicate matches contribute once.
    #[must_use]
    pub fn assess(self, matches: impl IntoIterator<Item = RuleMatch>) -> Assessment {
        let mut unique = std::collections::BTreeMap::new();
        for matched in matches
            .into_iter()
            .filter(|matched| matched.level <= self.paranoia)
        {
            let weight = matched.severity.score();
            unique
                .entry(matched.id)
                .and_modify(|score: &mut u16| *score = (*score).max(weight))
                .or_insert(weight);
        }
        let score = unique.values().copied().fold(0, u16::saturating_add);
        Assessment {
            score,
            rule_ids: unique.into_keys().collect(),
            blocked: score >= self.threshold.get(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_are_scored_once_and_levels_control_the_decision() {
        let warning = RuleMatch {
            id: 1,
            level: ParanoiaLevel::One,
            severity: Severity::Warning,
        };
        let notice = RuleMatch {
            id: 2,
            level: ParanoiaLevel::Two,
            severity: Severity::Notice,
        };
        let matches = [warning, warning, notice];
        let default = Policy::default();
        assert_eq!(
            default.assess(matches),
            Assessment {
                score: 3,
                rule_ids: vec![1],
                blocked: false
            }
        );
        let stricter = Policy {
            paranoia: ParanoiaLevel::Two,
            ..default
        };
        assert_eq!(
            stricter.assess(matches),
            Assessment {
                score: 5,
                rule_ids: vec![1, 2],
                blocked: true
            }
        );
    }
}
