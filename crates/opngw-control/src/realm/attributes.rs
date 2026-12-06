//! Typed, directory-defined profile data.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Type of a custom profile field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttributeKind {
    /// A string of up to 500 characters.
    Text,
    /// An integer in the exact JSON number range shared with JavaScript.
    Integer,
    /// True or false.
    Boolean,
}

impl AttributeKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Integer => "integer",
            Self::Boolean => "boolean",
        }
    }
}

/// Definition of one custom field.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Attribute {
    /// Stable key, unique in the directory.
    pub key: String,
    /// Name displayed in the console.
    pub label: String,
    /// Value type.
    pub kind: AttributeKind,
    /// The application resource whose manifest defines it; only deployments change it then.
    pub managed_by: Option<crate::realm::org::ManagedBy>,
}

/// A value of a custom field.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum AttributeValue {
    /// Text.
    Text(String),
    /// Integer.
    Integer(i64),
    /// Boolean.
    Boolean(bool),
}

impl AttributeValue {
    pub(crate) const fn kind(&self) -> AttributeKind {
        match self {
            Self::Text(_) => AttributeKind::Text,
            Self::Integer(_) => AttributeKind::Integer,
            Self::Boolean(_) => AttributeKind::Boolean,
        }
    }

    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Text(text) => text.chars().count() <= 500 && !text.chars().any(char::is_control),
            Self::Integer(value) => value.unsigned_abs() <= 9_007_199_254_740_991,
            Self::Boolean(_) => true,
        }
    }
}

/// Custom profile values indexed by field key.
pub type AttributeValues = BTreeMap<String, AttributeValue>;
