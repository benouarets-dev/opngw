//! API discovery and schema learning (PLAN §5.8, M11).
//!
//! Pure, bounded, privacy-minimized structural analysis of observed API traffic:
//! - Normalizes dynamic path segments (UUIDs, numeric IDs, hex/prefixed tokens) into OpenAPI path
//!   templates (`/users/{uuid}/orders/{id}`).
//! - Infers query parameter types and JSON request-body schemas strictly as types/formats — never
//!   retaining raw request values.
//! - Merges structural observations across requests or gateway nodes and exports a valid OpenAPI
//!   3.1.0 document directly loadable by [`crate::openapi::Spec::compile`].

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// Maximum JSON nesting depth inspected when learning a request body schema.
const MAX_SCHEMA_DEPTH: usize = 6;
/// Maximum properties learned per JSON object.
const MAX_OBJECT_PROPERTIES: usize = 32;
/// Maximum query parameters learned per endpoint.
pub const MAX_QUERY_PARAMS: usize = 32;

/// Inferred JSON/query scalar type (never carries sample values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarKind {
    /// Whole number (`integer`).
    Integer,
    /// Floating-point number (`number`).
    Number,
    /// `true` or `false` (`boolean`).
    Boolean,
    /// RFC 4122 UUID string (`string`, format `uuid`).
    Uuid,
    /// Simple email string (`string`, format `email`).
    Email,
    /// RFC 3339 date-time string (`string`, format `date-time`).
    DateTime,
    /// Generic string (`string`).
    String,
}

impl ScalarKind {
    /// OpenAPI / JSON Schema primitive type name.
    #[must_use]
    pub const fn json_type(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Uuid | Self::Email | Self::DateTime | Self::String => "string",
        }
    }

    /// Optional OpenAPI string format.
    #[must_use]
    pub const fn format(self) -> Option<&'static str> {
        match self {
            Self::Uuid => Some("uuid"),
            Self::Email => Some("email"),
            Self::DateTime => Some("date-time"),
            Self::Integer | Self::Number | Self::Boolean | Self::String => None,
        }
    }

    /// Wire representation string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Uuid => "uuid",
            Self::Email => "email",
            Self::DateTime => "date-time",
            Self::String => "string",
        }
    }

    /// Parses a wire string back into [`ScalarKind`].
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "integer" => Self::Integer,
            "number" => Self::Number,
            "boolean" => Self::Boolean,
            "uuid" => Self::Uuid,
            "email" => Self::Email,
            "date-time" => Self::DateTime,
            _ => Self::String,
        }
    }

    /// Widens two observed scalar types into their least upper bound.
    #[must_use]
    pub const fn widen(self, other: Self) -> Self {
        if self as u8 == other as u8 {
            return self;
        }
        match (self, other) {
            (Self::Integer, Self::Number) | (Self::Number, Self::Integer) => Self::Number,
            _ => Self::String,
        }
    }
}

/// Path parameter extracted from a dynamic path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathParam {
    /// Parameter name inside `{...}` (e.g. `uuid`, `id`, `id2`).
    pub name: String,
    /// Inferred scalar kind.
    pub kind: ScalarKind,
}

/// Learned structural JSON schema node (types and property presence counts only, never values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LearnedSchema {
    /// JSON object with sample count and per-property `(seen_count, schema)` map.
    Object {
        /// Number of object observations merged into this node.
        samples: u64,
        /// Observed properties and how many samples included each property.
        properties: BTreeMap<String, (u64, Self)>,
    },
    /// JSON array with merged element schema.
    Array {
        /// Element schema (`None` if only empty arrays were seen).
        items: Option<Box<Self>>,
    },
    /// Scalar JSON value.
    Scalar(ScalarKind),
    /// Only `null` observed so far.
    Null,
    /// Mixed incompatible JSON types (e.g. object and string).
    Any,
}

impl LearnedSchema {
    /// Infers a structural schema from raw JSON request bytes (`None` if invalid JSON).
    #[must_use]
    pub fn from_json_bytes(bytes: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        Some(Self::from_value(&value, 0))
    }

    fn from_value(value: &Value, depth: usize) -> Self {
        if depth >= MAX_SCHEMA_DEPTH {
            return Self::Any;
        }
        match value {
            Value::Null => Self::Null,
            Value::Bool(_) => Self::Scalar(ScalarKind::Boolean),
            Value::Number(n) => {
                if n.is_i64() || n.is_u64() {
                    Self::Scalar(ScalarKind::Integer)
                } else {
                    Self::Scalar(ScalarKind::Number)
                }
            }
            Value::String(s) => Self::Scalar(infer_string_scalar(s)),
            Value::Array(items) => {
                let mut merged: Option<Self> = None;
                for item in items.iter().take(16) {
                    let node = Self::from_value(item, depth + 1);
                    merged = Some(match merged {
                        Some(mut prev) => {
                            prev.merge(node, depth + 1);
                            prev
                        }
                        None => node,
                    });
                }
                Self::Array {
                    items: merged.map(Box::new),
                }
            }
            Value::Object(map) => {
                let mut properties = BTreeMap::new();
                for (k, v) in map.iter().take(MAX_OBJECT_PROPERTIES) {
                    properties.insert(k.clone(), (1, Self::from_value(v, depth + 1)));
                }
                Self::Object {
                    samples: 1,
                    properties,
                }
            }
        }
    }

    /// Merges another structural observation into `self` in place.
    pub fn merge(&mut self, other: Self, depth: usize) {
        if depth >= MAX_SCHEMA_DEPTH {
            *self = Self::Any;
            return;
        }
        match (self, other) {
            (slot @ Self::Null, other) => *slot = other,
            (_, Self::Null) | (Self::Any, _) => {}
            (Self::Scalar(a), Self::Scalar(b)) => *a = a.widen(b),
            (Self::Array { items: a }, Self::Array { items: b }) => match (a, b) {
                (Some(left), Some(right)) => left.merge(*right, depth + 1),
                (slot @ None, Some(right)) => *slot = Some(right),
                (_, None) => {}
            },
            (
                Self::Object {
                    samples: s1,
                    properties: p1,
                },
                Self::Object {
                    samples: s2,
                    properties: p2,
                },
            ) => {
                *s1 = s1.saturating_add(s2);
                for (k, (cnt, schema)) in p2 {
                    if let Some((existing_cnt, existing_schema)) = p1.get_mut(&k) {
                        *existing_cnt = existing_cnt.saturating_add(cnt);
                        existing_schema.merge(schema, depth + 1);
                    } else if p1.len() < MAX_OBJECT_PROPERTIES {
                        p1.insert(k, (cnt, schema));
                    }
                }
            }
            (slot, _) => *slot = Self::Any,
        }
    }

    /// Renders this learned structure as a JSON Schema object suitable for OpenAPI 3.1.
    #[must_use]
    pub fn to_json_schema(&self) -> Value {
        match self {
            Self::Null | Self::Any => json!({}),
            Self::Scalar(kind) => {
                let mut obj = Map::new();
                obj.insert("type".into(), json!(kind.json_type()));
                if let Some(fmt) = kind.format() {
                    obj.insert("format".into(), json!(fmt));
                }
                Value::Object(obj)
            }
            Self::Array { items } => {
                let mut obj = Map::new();
                obj.insert("type".into(), json!("array"));
                if let Some(item_schema) = items {
                    obj.insert("items".into(), item_schema.to_json_schema());
                }
                Value::Object(obj)
            }
            Self::Object {
                samples,
                properties,
            } => {
                let mut props = Map::new();
                let mut required = Vec::new();
                for (name, (seen, schema)) in properties {
                    props.insert(name.clone(), schema.to_json_schema());
                    if *samples >= 2 && *seen == *samples {
                        required.push(Value::String(name.clone()));
                    }
                }
                let mut obj = Map::new();
                obj.insert("type".into(), json!("object"));
                obj.insert("properties".into(), Value::Object(props));
                if !required.is_empty() {
                    obj.insert("required".into(), Value::Array(required));
                }
                Value::Object(obj)
            }
        }
    }
}

/// Normalizes a concrete request path into an OpenAPI path template and returns extracted path
/// parameters (e.g. `"/users/550e8400-e29b-41d4-a716-446655440000/orders/42"` →
/// `"/users/{uuid}/orders/{id}"`).
#[must_use]
pub fn normalize_path(path: &str) -> (String, Vec<PathParam>) {
    let trimmed = path.split('?').next().unwrap_or(path);
    if trimmed == "/" || trimmed.is_empty() {
        return ("/".to_owned(), Vec::new());
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut params = Vec::new();
    let mut id_count: usize = 0;
    let mut uuid_count: usize = 0;
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        if is_uuid(seg) {
            uuid_count += 1;
            let name = if uuid_count == 1 {
                "uuid".to_owned()
            } else {
                format!("uuid{uuid_count}")
            };
            out.push('{');
            out.push_str(&name);
            out.push('}');
            params.push(PathParam {
                name,
                kind: ScalarKind::Uuid,
            });
        } else if is_integer_id(seg) {
            id_count += 1;
            let name = if id_count == 1 {
                "id".to_owned()
            } else {
                format!("id{id_count}")
            };
            out.push('{');
            out.push_str(&name);
            out.push('}');
            params.push(PathParam {
                name,
                kind: ScalarKind::Integer,
            });
        } else if is_opaque_id(seg) {
            id_count += 1;
            let name = if id_count == 1 {
                "id".to_owned()
            } else {
                format!("id{id_count}")
            };
            out.push('{');
            out.push_str(&name);
            out.push('}');
            params.push(PathParam {
                name,
                kind: ScalarKind::String,
            });
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    (out, params)
}

/// Extracts query parameter names and inferred scalar types from a raw query string (never
/// retaining values).
#[must_use]
pub fn infer_query_params(query: &str) -> Vec<(String, ScalarKind)> {
    let mut out = Vec::new();
    if query.is_empty() {
        return out;
    }
    for pair in query
        .split('&')
        .filter(|p| !p.is_empty())
        .take(MAX_QUERY_PARAMS)
    {
        let (name, val) = pair.split_once('=').unwrap_or((pair, ""));
        let name = name.trim();
        if name.is_empty() || name.len() > 64 {
            continue;
        }
        let kind = infer_query_scalar(val);
        out.push((name.to_owned(), kind));
    }
    out
}

/// Input summary of one discovered endpoint used to render an OpenAPI 3.1.0 document.
#[derive(Debug, Clone)]
pub struct ExportEndpoint {
    /// HTTP method (`GET`, `POST`, …).
    pub method: String,
    /// OpenAPI path template (e.g. `/users/{uuid}/orders/{id}`).
    pub path_template: String,
    /// Observed query parameters `(name, scalar_kind)`.
    pub query_params: Vec<(String, ScalarKind)>,
    /// Observed request content types.
    pub content_types: Vec<String>,
    /// Optional learned JSON Schema for `application/json` request bodies.
    pub request_schema: Option<Value>,
    /// Observed HTTP status codes.
    pub statuses: Vec<u16>,
}

/// Renders discovered endpoints into a valid OpenAPI 3.1.0 JSON document that can be validated
/// directly by [`crate::openapi::Spec::compile`].
#[must_use]
pub fn to_openapi(title: &str, endpoints: &[ExportEndpoint]) -> Value {
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for ep in endpoints {
        let method_key = ep.method.to_ascii_lowercase();
        if !matches!(
            method_key.as_str(),
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
        ) {
            continue;
        }
        let (_, path_params) = normalize_path(&ep.path_template);
        let mut parameters = Vec::new();
        for p in path_params {
            let mut schema = Map::new();
            schema.insert("type".into(), json!(p.kind.json_type()));
            if let Some(fmt) = p.kind.format() {
                schema.insert("format".into(), json!(fmt));
            }
            parameters.push(json!({
                "name": p.name,
                "in": "path",
                "required": true,
                "schema": Value::Object(schema),
            }));
        }
        for (name, kind) in &ep.query_params {
            let mut schema = Map::new();
            schema.insert("type".into(), json!(kind.json_type()));
            if let Some(fmt) = kind.format() {
                schema.insert("format".into(), json!(fmt));
            }
            parameters.push(json!({
                "name": name,
                "in": "query",
                "required": false,
                "schema": Value::Object(schema),
            }));
        }

        let mut op = Map::new();
        if !parameters.is_empty() {
            op.insert("parameters".into(), Value::Array(parameters));
        }
        if let Some(schema) = &ep.request_schema {
            op.insert(
                "requestBody".into(),
                json!({
                    "required": true,
                    "content": {
                        "application/json": { "schema": schema }
                    }
                }),
            );
        }
        let mut responses = Map::new();
        if ep.statuses.is_empty() {
            responses.insert("200".into(), json!({ "description": "Observed response" }));
        } else {
            for status in &ep.statuses {
                responses.insert(
                    status.to_string(),
                    json!({ "description": format!("Observed HTTP {status}") }),
                );
            }
        }
        op.insert("responses".into(), Value::Object(responses));

        paths
            .entry(ep.path_template.clone())
            .or_default()
            .insert(method_key, Value::Object(op));
    }

    let paths_obj: Map<String, Value> = paths
        .into_iter()
        .map(|(k, v)| (k, Value::Object(v)))
        .collect();
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": title,
            "version": "learned"
        },
        "paths": Value::Object(paths_obj)
    })
}

fn infer_query_scalar(val: &str) -> ScalarKind {
    if val.is_empty() {
        return ScalarKind::String;
    }
    if val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("false") {
        return ScalarKind::Boolean;
    }
    if val.parse::<i64>().is_ok() {
        return ScalarKind::Integer;
    }
    if val.parse::<f64>().is_ok() {
        return ScalarKind::Number;
    }
    infer_string_scalar(val)
}

fn infer_string_scalar(s: &str) -> ScalarKind {
    if is_uuid(s) {
        ScalarKind::Uuid
    } else if is_rfc3339_datetime(s) {
        ScalarKind::DateTime
    } else if is_simple_email(s) {
        ScalarKind::Email
    } else {
        ScalarKind::String
    }
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}

fn is_integer_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_opaque_id(s: &str) -> bool {
    // 16..=64 hex chars (e.g. MongoDB ObjectId, SHA prefix)
    if (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Prefixed Stripe/opngw-style IDs like `ord_1a2b3c4d5e` or `usr_9f8e7d6c`
    if let Some((prefix, rest)) = s.split_once('_')
        && (2..=6).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_lowercase())
        && (8..=64).contains(&rest.len())
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && rest.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Long mixed alphanumeric token (>= 20 chars with digits + letters)
    s.len() >= 20
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_rfc3339_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20
        && b.len() <= 35
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b't')
        && b[13] == b':'
        && b[16] == b':'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_simple_email(s: &str) -> bool {
    if s.len() < 5 || s.len() > 254 || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_uuids_numeric_and_opaque_ids_with_disambiguation() {
        let (tpl, params) = normalize_path(
            "/users/550e8400-e29b-41d4-a716-446655440000/orders/42/items/ord_9a8b7c6d5e",
        );
        assert_eq!(tpl, "/users/{uuid}/orders/{id}/items/{id2}");
        assert_eq!(params.len(), 3);
        assert_eq!(params[0].kind, ScalarKind::Uuid);
        assert_eq!(params[1].kind, ScalarKind::Integer);
        assert_eq!(params[2].kind, ScalarKind::String);

        let (static_tpl, static_params) = normalize_path("/api/v1/health");
        assert_eq!(static_tpl, "/api/v1/health");
        assert_eq!(static_params, []);
    }

    #[test]
    fn learns_json_schema_and_exports_valid_compilable_openapi() {
        let mut s1 = LearnedSchema::from_json_bytes(
            br#"{"email":"a@example.com","amount":10,"note":"first"}"#,
        )
        .unwrap();
        let s2 =
            LearnedSchema::from_json_bytes(br#"{"email":"b@example.com","amount":19.5}"#).unwrap();
        s1.merge(s2, 0);

        let json_schema = s1.to_json_schema();
        assert_eq!(json_schema["properties"]["email"]["format"], "email");
        assert_eq!(json_schema["properties"]["amount"]["type"], "number");
        let req = json_schema["required"].as_array().unwrap();
        assert!(req.contains(&json!("email")));
        assert!(req.contains(&json!("amount")));
        assert!(!req.contains(&json!("note")));

        let doc = to_openapi(
            "Discovered API",
            &[ExportEndpoint {
                method: "POST".into(),
                path_template: "/users/{uuid}/orders".into(),
                query_params: vec![("dry_run".into(), ScalarKind::Boolean)],
                content_types: vec!["application/json".into()],
                request_schema: Some(json_schema),
                statuses: vec![201],
            }],
        );
        // Must compile directly in our OpenAPI validator!
        let compiled = crate::openapi::Spec::compile(&doc).expect("valid OpenAPI 3.1");
        let headers = http::HeaderMap::new();
        let matched = compiled.check(&crate::openapi::Request {
            method: "POST",
            path: "/users/550e8400-e29b-41d4-a716-446655440000/orders",
            version: None,
            query: "dry_run=true",
            headers: &headers,
        });
        assert_eq!(matched.violations, []);
        let violations = compiled.check_body(
            &matched,
            Some("application/json"),
            br#"{"email":"c@example.com","amount":5.5}"#,
        );
        assert_eq!(violations, []);
    }
}
