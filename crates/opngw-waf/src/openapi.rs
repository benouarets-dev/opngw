//! Request validation against an OpenAPI 3.0/3.1 document (positive security, PLAN §5.8): only
//! requests that the API describes pass – known path and method, declared query parameters and
//! headers with valid values, an allowed content type and a JSON body that matches its schema.
//!
//! The document is compiled once per configuration (local `$ref`s resolved into an arena, so
//! recursive schemas work); validation is bounded in depth and work per request. Supported schema
//! keywords: `type` (also lists and `nullable`), `enum`, `const`, `properties`, `required`,
//! `additionalProperties`, `items`, `minItems`/`maxItems`, `minLength`/`maxLength`, `pattern`,
//! `minimum`/`maximum` (with both forms of `exclusive…`), `minProperties`/`maxProperties`,
//! `allOf`/`anyOf`/`oneOf`. Unknown keywords are ignored (the request passes on them).

use std::collections::HashMap;

use regex::Regex;
use serde_json::Value;

/// Largest document accepted.
pub const MAX_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;
/// Nesting of a request body that is validated at most (deeper levels are a violation).
const MAX_DEPTH: usize = 64;
/// Schema checks per request at most (protects against pathological bodies).
const MAX_STEPS: usize = 100_000;
/// Violations reported per request at most.
const MAX_VIOLATIONS: usize = 10;

/// A document that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{pointer}: {message}")]
pub struct SpecError {
    /// JSON pointer into the document.
    pub pointer: String,
    /// What is wrong.
    pub message: String,
}

fn spec_error(pointer: &str, message: impl Into<String>) -> SpecError {
    SpecError {
        pointer: if pointer.is_empty() {
            "/".into()
        } else {
            pointer.into()
        },
        message: message.into(),
    }
}

/// A violation: check (`path`, `method`, `query`, `header`, `content_type`, `body`) and location
/// (`path`, `arg:limit`, `header:x-key`, `body/items/0/name`), never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Which check failed.
    pub check: &'static str,
    /// Where.
    pub location: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl Ty {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "null" => Self::Null,
            "boolean" => Self::Boolean,
            "integer" => Self::Integer,
            "number" => Self::Number,
            "string" => Self::String,
            "array" => Self::Array,
            "object" => Self::Object,
            _ => return None,
        })
    }

    fn of(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(_) => Self::Boolean,
            Value::Number(n) if n.is_i64() || n.is_u64() => Self::Integer,
            Value::Number(n) if n.as_f64().is_some_and(|f| f.fract() == 0.0) => Self::Integer,
            Value::Number(_) => Self::Number,
            Value::String(_) => Self::String,
            Value::Array(_) => Self::Array,
            Value::Object(_) => Self::Object,
        }
    }
}

#[derive(Debug, Clone, Default)]
enum Additional {
    #[default]
    Any,
    None,
    Schema(usize),
}

/// A compiled schema; children are indices into the arena.
#[derive(Debug, Clone, Default)]
struct Schema {
    types: Option<Vec<Ty>>,
    values: Option<Vec<Value>>,
    properties: Vec<(String, usize)>,
    required: Vec<String>,
    additional: Additional,
    items: Option<usize>,
    min_items: Option<usize>,
    max_items: Option<usize>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    pattern: Option<Regex>,
    minimum: Option<(f64, bool)>,
    maximum: Option<(f64, bool)>,
    min_properties: Option<usize>,
    max_properties: Option<usize>,
    all_of: Vec<usize>,
    any_of: Vec<usize>,
    one_of: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    Path,
    Query,
    Header,
}

#[derive(Debug, Clone)]
struct Param {
    name: String,
    location: In,
    required: bool,
    schema: Option<usize>,
}

#[derive(Debug, Clone)]
struct Operation {
    params: Vec<Param>,
    body_required: bool,
    /// Media types (lower case, `*` wildcards) and the schema of JSON bodies.
    content: Vec<(String, Option<usize>)>,
}

#[derive(Debug, Clone)]
enum Segment {
    Literal(String),
    Param(String),
}

#[derive(Debug, Clone)]
struct PathItem {
    segments: Vec<Segment>,
    operations: HashMap<String, Operation>,
}

/// A compiled OpenAPI document.
#[derive(Debug, Clone)]
pub struct Spec {
    paths: Vec<PathItem>,
    schemas: Vec<Schema>,
    /// Base paths of `servers`, longest first.
    bases: Vec<String>,
}

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

struct Compiler<'a> {
    doc: &'a Value,
    schemas: Vec<Schema>,
    refs: HashMap<String, usize>,
}

fn pointer_escape(part: &str) -> String {
    part.replace('~', "~0").replace('/', "~1")
}

fn usize_of(value: &Value) -> Option<usize> {
    value.as_u64().and_then(|n| usize::try_from(n).ok())
}

impl Compiler<'_> {
    /// Follows local `$ref`s (`#/components/...`) of parameters and request bodies.
    fn deref(&self, value: &Value, at: &str) -> Result<(Value, String), SpecError> {
        let mut current = value.clone();
        let mut pointer = at.to_owned();
        for _ in 0..32 {
            let Some(reference) = current
                .get("$ref")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                return Ok((current, pointer));
            };
            let Some(target) = reference.strip_prefix('#') else {
                return Err(spec_error(&pointer, "only local $ref (#/...) is supported"));
            };
            current = self
                .doc
                .pointer(target)
                .cloned()
                .ok_or_else(|| spec_error(&pointer, format!("$ref {reference} not found")))?;
            target.clone_into(&mut pointer);
        }
        Err(spec_error(at, "$ref chain too long"))
    }

    fn schema(&mut self, value: &Value, at: &str) -> Result<usize, SpecError> {
        if let Some(reference) = value.get("$ref").and_then(Value::as_str) {
            if let Some(&index) = self.refs.get(reference) {
                return Ok(index);
            }
            let target = reference
                .strip_prefix('#')
                .ok_or_else(|| spec_error(at, "only local $ref (#/...) is supported"))?;
            let resolved = self
                .doc
                .pointer(target)
                .ok_or_else(|| spec_error(at, format!("$ref {reference} not found")))?;
            // Reserve the slot first: recursive schemas point back to it.
            let index = self.schemas.len();
            self.schemas.push(Schema::default());
            self.refs.insert(reference.to_owned(), index);
            let compiled = self.compile_body(resolved, target)?;
            self.schemas[index] = compiled;
            return Ok(index);
        }
        let compiled = self.compile_body(value, at)?;
        self.schemas.push(compiled);
        Ok(self.schemas.len() - 1)
    }

    fn list(&mut self, value: &Value, key: &str, at: &str) -> Result<Vec<usize>, SpecError> {
        let Some(items) = value.get(key).and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        items
            .iter()
            .enumerate()
            .map(|(i, s)| self.schema(s, &format!("{at}/{key}/{i}")))
            .collect()
    }

    fn compile_body(&mut self, value: &Value, at: &str) -> Result<Schema, SpecError> {
        if value.as_bool() == Some(true) || value.as_object().is_some_and(serde_json::Map::is_empty)
        {
            return Ok(Schema::default());
        }
        let Some(object) = value.as_object() else {
            return Err(spec_error(at, "a schema must be an object"));
        };
        let mut schema = Schema::default();
        let nullable = object.get("nullable").and_then(Value::as_bool) == Some(true);
        schema.types = match object.get("type") {
            Some(Value::String(t)) => {
                Some(vec![Ty::parse(t).ok_or_else(|| {
                    spec_error(at, format!("unknown type {t}"))
                })?])
            }
            Some(Value::Array(list)) => Some(
                list.iter()
                    .map(|t| t.as_str().and_then(Ty::parse))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| spec_error(at, "unknown type in list"))?,
            ),
            _ => None,
        };
        if nullable && let Some(types) = schema.types.as_mut() {
            types.push(Ty::Null);
        }
        schema.values = match (object.get("enum"), object.get("const")) {
            (Some(Value::Array(values)), _) => Some(values.clone()),
            (_, Some(value)) => Some(vec![value.clone()]),
            _ => None,
        };
        if let Some(properties) = object.get("properties").and_then(Value::as_object) {
            for (name, property) in properties {
                let index = self.schema(
                    property,
                    &format!("{at}/properties/{}", pointer_escape(name)),
                )?;
                schema.properties.push((name.clone(), index));
            }
        }
        schema.required = object
            .get("required")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });
        schema.additional = match object.get("additionalProperties") {
            Some(Value::Bool(false)) => Additional::None,
            Some(Value::Object(_)) => Additional::Schema(self.schema(
                &object["additionalProperties"],
                &format!("{at}/additionalProperties"),
            )?),
            _ => Additional::Any,
        };
        if let Some(items) = object.get("items") {
            schema.items = Some(self.schema(items, &format!("{at}/items"))?);
        }
        schema.min_items = object.get("minItems").and_then(usize_of);
        schema.max_items = object.get("maxItems").and_then(usize_of);
        schema.min_length = object.get("minLength").and_then(usize_of);
        schema.max_length = object.get("maxLength").and_then(usize_of);
        schema.min_properties = object.get("minProperties").and_then(usize_of);
        schema.max_properties = object.get("maxProperties").and_then(usize_of);
        if let Some(pattern) = object.get("pattern").and_then(Value::as_str) {
            let regex = regex::RegexBuilder::new(pattern)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| spec_error(&format!("{at}/pattern"), e.to_string()))?;
            schema.pattern = Some(regex);
        }
        let bound = |key: &str, exclusive: &str| -> Option<(f64, bool)> {
            match (
                object.get(key).and_then(Value::as_f64),
                object.get(exclusive),
            ) {
                // 3.1: exclusiveMinimum is the bound itself.
                (_, Some(Value::Number(n))) => n.as_f64().map(|v| (v, true)),
                // 3.0: a flag next to minimum.
                (Some(v), Some(Value::Bool(flag))) => Some((v, *flag)),
                (Some(v), _) => Some((v, false)),
                _ => None,
            }
        };
        schema.minimum = bound("minimum", "exclusiveMinimum");
        schema.maximum = bound("maximum", "exclusiveMaximum");
        schema.all_of = self.list(value, "allOf", at)?;
        schema.any_of = self.list(value, "anyOf", at)?;
        schema.one_of = self.list(value, "oneOf", at)?;
        Ok(schema)
    }

    fn parameter(&mut self, value: &Value, at: &str) -> Result<Option<Param>, SpecError> {
        let (value, at) = self.deref(value, at)?;
        let location = match value.get("in").and_then(Value::as_str) {
            Some("path") => In::Path,
            Some("query") => In::Query,
            Some("header") => In::Header,
            // Cookie parameters are not checked.
            Some("cookie") => return Ok(None),
            _ => {
                return Err(spec_error(
                    &at,
                    "parameter needs in: path, query, header or cookie",
                ));
            }
        };
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| spec_error(&at, "parameter needs a name"))?;
        let schema = match value.get("schema") {
            Some(s) => Some(self.schema(s, &format!("{at}/schema"))?),
            None => None,
        };
        Ok(Some(Param {
            name: if location == In::Header {
                name.to_ascii_lowercase()
            } else {
                name.to_owned()
            },
            location,
            required: location == In::Path
                || value.get("required").and_then(Value::as_bool) == Some(true),
            schema,
        }))
    }

    fn operation(
        &mut self,
        value: &Value,
        shared: &[Param],
        at: &str,
    ) -> Result<Operation, SpecError> {
        let mut params = shared.to_vec();
        if let Some(list) = value.get("parameters").and_then(Value::as_array) {
            for (i, p) in list.iter().enumerate() {
                if let Some(param) = self.parameter(p, &format!("{at}/parameters/{i}"))? {
                    // Operation parameters override path-level ones.
                    params.retain(|q| !(q.name == param.name && q.location == param.location));
                    params.push(param);
                }
            }
        }
        let (mut body_required, mut content) = (false, Vec::new());
        if let Some(body) = value.get("requestBody") {
            let (body, body_at) = self.deref(body, &format!("{at}/requestBody"))?;
            body_required = body.get("required").and_then(Value::as_bool) == Some(true);
            if let Some(types) = body.get("content").and_then(Value::as_object) {
                for (media, entry) in types {
                    let media = media.to_ascii_lowercase();
                    let json = media.contains("json");
                    let schema = match entry.get("schema") {
                        Some(s) if json => Some(self.schema(
                            s,
                            &format!("{body_at}/content/{}/schema", pointer_escape(&media)),
                        )?),
                        _ => None,
                    };
                    content.push((media, schema));
                }
            }
        }
        Ok(Operation {
            params,
            body_required,
            content,
        })
    }
}

impl Spec {
    /// Compiles an OpenAPI 3.x document (JSON).
    ///
    /// # Errors
    ///
    /// Returns the first problem with its JSON pointer.
    pub fn compile(doc: &Value) -> Result<Self, SpecError> {
        let version = doc
            .get("openapi")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !version.starts_with("3.") {
            return Err(spec_error(
                "/openapi",
                "an OpenAPI 3.0 or 3.1 document is required",
            ));
        }
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| spec_error("/paths", "the document has no paths"))?;
        let mut compiler = Compiler {
            doc,
            schemas: Vec::new(),
            refs: HashMap::new(),
        };
        let mut items = Vec::new();
        for (template, item) in paths {
            let at = format!("/paths/{}", pointer_escape(template));
            if !template.starts_with('/') {
                return Err(spec_error(&at, "paths must start with /"));
            }
            let (item, item_at) = compiler.deref(item, &at)?;
            let mut shared = Vec::new();
            if let Some(list) = item.get("parameters").and_then(Value::as_array) {
                for (i, p) in list.iter().enumerate() {
                    if let Some(param) =
                        compiler.parameter(p, &format!("{item_at}/parameters/{i}"))?
                    {
                        shared.push(param);
                    }
                }
            }
            let mut operations = HashMap::new();
            for method in METHODS {
                if let Some(op) = item.get(method) {
                    let operation =
                        compiler.operation(op, &shared, &format!("{item_at}/{method}"))?;
                    operations.insert(method.to_ascii_uppercase(), operation);
                }
            }
            let segments = template
                .split('/')
                .skip(1)
                .map(
                    |s| match s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        Some(name) => Segment::Param(name.to_owned()),
                        None => Segment::Literal(s.to_owned()),
                    },
                )
                .collect();
            items.push(PathItem {
                segments,
                operations,
            });
        }
        // More literal segments first: `/users/me` wins over `/users/{id}`.
        items.sort_by_key(|p| {
            std::cmp::Reverse(
                p.segments
                    .iter()
                    .filter(|s| matches!(s, Segment::Literal(_)))
                    .count(),
            )
        });
        Ok(Self {
            paths: items,
            schemas: compiler.schemas,
            bases: server_paths(doc),
        })
    }

    /// Number of described operations.
    #[must_use]
    pub fn operations(&self) -> usize {
        self.paths.iter().map(|p| p.operations.len()).sum()
    }
}

/// The request parts validated.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Method (upper case).
    pub method: &'a str,
    /// Path as the API sees it (after a stripped route prefix), percent-encoded; with or without
    /// the base path of a server.
    pub path: &'a str,
    /// Version the gateway selected (`2` for `/v2/…`); its segment is removed from `path` but may
    /// start a server's base path (`https://api.example.com/v2`).
    pub version: Option<&'a str>,
    /// Query string without `?`.
    pub query: &'a str,
    /// Headers.
    pub headers: &'a http::HeaderMap,
}

/// Result of the first validation step (everything but the body).
#[derive(Debug, Clone)]
pub struct Matched<'s> {
    operation: Option<&'s Operation>,
    /// Violations so far.
    pub violations: Vec<Violation>,
}

impl Matched<'_> {
    /// Whether the body must be read for [`Spec::check_body`].
    #[must_use]
    pub fn wants_body(&self) -> bool {
        self.operation
            .is_some_and(|op| op.body_required || !op.content.is_empty())
    }
}

fn decode(text: &str) -> String {
    crate::managed::normalize::url_decode(text, true).into_owned()
}

/// A parameter value (always text) as JSON for its schema: numbers and booleans are parsed.
fn coerce(text: &str, schema: &Schema) -> Value {
    let wants = |t: Ty| schema.types.as_ref().is_some_and(|ts| ts.contains(&t));
    if wants(Ty::Integer) || wants(Ty::Number) {
        if let Ok(n) = text.parse::<i64>() {
            return Value::from(n);
        }
        if let Some(n) = text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
        {
            return Value::Number(n);
        }
    }
    if wants(Ty::Boolean)
        && let Ok(b) = text.parse::<bool>()
    {
        return Value::Bool(b);
    }
    Value::String(text.to_owned())
}

struct Validator<'s> {
    schemas: &'s [Schema],
    steps: usize,
}

impl Validator<'_> {
    fn valid(&mut self, index: usize, value: &Value, depth: usize) -> bool {
        let mut errors = Vec::new();
        self.check(index, value, depth, "", &mut errors);
        errors.is_empty()
    }

    #[allow(clippy::too_many_lines)]
    fn check(
        &mut self,
        index: usize,
        value: &Value,
        depth: usize,
        at: &str,
        out: &mut Vec<String>,
    ) {
        self.steps += 1;
        if depth > MAX_DEPTH || self.steps > MAX_STEPS {
            out.push(at.to_owned());
            return;
        }
        // The arena outlives `self`, so its schemas can be read while `self` counts steps.
        let schemas = self.schemas;
        let Some(schema) = schemas.get(index) else {
            return;
        };
        let ty = Ty::of(value);
        if let Some(types) = &schema.types
            && !types.contains(&ty)
            && !(ty == Ty::Integer && types.contains(&Ty::Number))
        {
            out.push(at.to_owned());
            return;
        }
        if schema.values.as_ref().is_some_and(|v| !v.contains(value)) {
            out.push(at.to_owned());
            return;
        }
        match value {
            Value::String(s) => {
                let len = s.chars().count();
                if schema.min_length.is_some_and(|m| len < m)
                    || schema.max_length.is_some_and(|m| len > m)
                    || schema.pattern.as_ref().is_some_and(|p| !p.is_match(s))
                {
                    out.push(at.to_owned());
                }
            }
            Value::Number(n) => {
                let v = n.as_f64().unwrap_or(0.0);
                let low = schema
                    .minimum
                    .is_some_and(|(m, ex)| if ex { v <= m } else { v < m });
                let high = schema
                    .maximum
                    .is_some_and(|(m, ex)| if ex { v >= m } else { v > m });
                if low || high {
                    out.push(at.to_owned());
                }
            }
            Value::Array(items) => {
                if schema.min_items.is_some_and(|m| items.len() < m)
                    || schema.max_items.is_some_and(|m| items.len() > m)
                {
                    out.push(at.to_owned());
                }
                if let Some(item) = schema.items {
                    for (i, v) in items.iter().enumerate() {
                        self.check(item, v, depth + 1, &format!("{at}/{i}"), out);
                        if out.len() >= MAX_VIOLATIONS {
                            return;
                        }
                    }
                }
            }
            Value::Object(map) => {
                if schema.min_properties.is_some_and(|m| map.len() < m)
                    || schema.max_properties.is_some_and(|m| map.len() > m)
                {
                    out.push(at.to_owned());
                }
                for name in &schema.required {
                    if !map.contains_key(name) {
                        out.push(format!("{at}/{}", pointer_escape(name)));
                    }
                }
                for (name, v) in map {
                    let path = format!("{at}/{}", pointer_escape(name));
                    match schema.properties.iter().find(|(n, _)| n == name) {
                        Some((_, child)) => self.check(*child, v, depth + 1, &path, out),
                        None => match schema.additional {
                            Additional::Any => {}
                            Additional::None => out.push(path),
                            Additional::Schema(child) => {
                                self.check(child, v, depth + 1, &path, out);
                            }
                        },
                    }
                    if out.len() >= MAX_VIOLATIONS {
                        return;
                    }
                }
            }
            _ => {}
        }
        for &part in &schema.all_of {
            self.check(part, value, depth + 1, at, out);
        }
        if !schema.any_of.is_empty()
            && !schema
                .any_of
                .iter()
                .any(|&part| self.valid(part, value, depth + 1))
        {
            out.push(at.to_owned());
        }
        if !schema.one_of.is_empty() {
            let matching = schema
                .one_of
                .iter()
                .filter(|&&part| self.valid(part, value, depth + 1))
                .count();
            if matching != 1 {
                out.push(at.to_owned());
            }
        }
    }
}

fn content_type_violation() -> Violation {
    Violation {
        check: "content_type",
        location: "header:content-type".into(),
    }
}

fn media_matches(pattern: &str, actual: &str) -> bool {
    let (p_type, p_sub) = pattern.split_once('/').unwrap_or((pattern, "*"));
    let (a_type, a_sub) = actual.split_once('/').unwrap_or((actual, ""));
    (p_type == "*" || p_type == a_type) && (p_sub == "*" || p_sub == a_sub)
}

/// URL of a server object with its variables replaced by their defaults.
#[must_use]
pub fn server_url(server: &Value) -> Option<String> {
    let mut url = server.get("url")?.as_str()?.to_owned();
    if let Some(vars) = server.get("variables").and_then(Value::as_object) {
        for (name, var) in vars {
            if let Some(default) = var.get("default").and_then(Value::as_str) {
                url = url.replace(&format!("{{{name}}}"), default);
            }
        }
    }
    Some(url)
}

/// Path of a server object (`https://api.example.com/v1` → `/v1`, `/api` → `/api`); `None` for
/// the root and for unresolved variables.
#[must_use]
pub fn server_path(server: &Value) -> Option<String> {
    let url = server_url(server)?;
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("", |i| &rest[i..]),
        None => url,
    };
    let path = path.trim_end_matches('/');
    (path.starts_with('/') && !path.contains('{')).then(|| path.to_owned())
}

/// Base paths of the document's `servers` (without duplicates, longest first).
#[must_use]
pub fn server_paths(doc: &Value) -> Vec<String> {
    let mut bases: Vec<String> = doc
        .get("servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(server_path)
        .collect();
    bases.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    bases.dedup();
    bases
}

impl Spec {
    /// The described path a request path matches, with the values of its path parameters. Paths
    /// are relative to a server's base path; a path without it matches as is (routes that strip
    /// it).
    fn find(&self, path: &str, version: Option<&str>) -> Option<(&PathItem, Vec<(&str, String)>)> {
        let versioned = version.map(|v| format!("/v{v}{path}"));
        let full = std::iter::once(path).chain(versioned.as_deref());
        full.flat_map(|p| {
            self.bases.iter().filter_map(move |base| {
                p.strip_prefix(base.as_str())
                    .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        })
        .map(|rest| if rest.is_empty() { "/" } else { rest })
        .chain(std::iter::once(path))
        .find_map(|p| self.find_path(p))
    }

    fn find_path(&self, path: &str) -> Option<(&PathItem, Vec<(&str, String)>)> {
        let segments: Vec<&str> = path.split('/').skip(1).collect();
        self.paths.iter().find_map(|item| {
            if item.segments.len() != segments.len() {
                return None;
            }
            let mut values = Vec::new();
            for (segment, actual) in item.segments.iter().zip(&segments) {
                match segment {
                    Segment::Literal(l) if l == &decode(actual) => {}
                    Segment::Param(name) if !actual.is_empty() => {
                        values.push((name.as_str(), decode(actual)));
                    }
                    Segment::Literal(_) | Segment::Param(_) => return None,
                }
            }
            Some((item, values))
        })
    }

    /// Checks path, method, parameters and headers.
    #[must_use]
    pub fn check(&self, request: &Request<'_>) -> Matched<'_> {
        let mut violations = Vec::new();
        let Some((item, path_values)) = self.find(request.path, request.version) else {
            violations.push(Violation {
                check: "path",
                location: "path".into(),
            });
            return Matched {
                operation: None,
                violations,
            };
        };
        let Some(operation) = item.operations.get(request.method) else {
            violations.push(Violation {
                check: "method",
                location: "method".into(),
            });
            return Matched {
                operation: None,
                violations,
            };
        };
        let mut validator = Validator {
            schemas: &self.schemas,
            steps: 0,
        };
        let query: Vec<(String, String)> = request
            .query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|pair| {
                let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
                (decode(n), decode(v))
            })
            .collect();
        for param in &operation.params {
            let values: Vec<String> = match param.location {
                In::Path => path_values
                    .iter()
                    .filter(|(n, _)| *n == param.name)
                    .map(|(_, v)| v.clone())
                    .collect(),
                In::Query => query
                    .iter()
                    .filter(|(n, _)| *n == param.name || *n == format!("{}[]", param.name))
                    .map(|(_, v)| v.clone())
                    .collect(),
                In::Header => request
                    .headers
                    .get_all(param.name.as_str())
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect(),
            };
            let (check, location) = match param.location {
                In::Path => ("path", format!("path:{}", param.name)),
                In::Query => ("query", format!("arg:{}", param.name)),
                In::Header => ("header", format!("header:{}", param.name)),
            };
            if values.is_empty() {
                if param.required {
                    violations.push(Violation { check, location });
                }
                continue;
            }
            let Some(index) = param.schema else {
                continue;
            };
            let schema = &self.schemas[index];
            let is_array = schema
                .types
                .as_ref()
                .is_some_and(|t| t.contains(&Ty::Array));
            let value = if is_array {
                let item = schema.items.and_then(|i| self.schemas.get(i));
                Value::Array(
                    values
                        .iter()
                        .flat_map(|v| v.split(','))
                        .map(|v| item.map_or_else(|| Value::String(v.to_owned()), |s| coerce(v, s)))
                        .collect(),
                )
            } else {
                coerce(&values[0], schema)
            };
            if !validator.valid(index, &value, 0) {
                violations.push(Violation { check, location });
            }
        }
        Matched {
            operation: Some(operation),
            violations,
        }
    }

    /// The schema for a content type, `None` if the operation does not accept it.
    fn content<'o>(
        operation: &'o Operation,
        content_type: Option<&str>,
    ) -> Option<&'o Option<usize>> {
        let media = content_type
            .and_then(|c| c.split(';').next())
            .map_or_else(String::new, |c| c.trim().to_ascii_lowercase());
        operation
            .content
            .iter()
            .find(|(pattern, _)| media_matches(pattern, &media))
            .map(|(_, schema)| schema)
    }

    /// Checks only the content type of a non-empty body that is not read (too large or streamed).
    #[must_use]
    pub fn check_content_type(
        &self,
        matched: &Matched<'_>,
        content_type: Option<&str>,
    ) -> Vec<Violation> {
        match matched.operation {
            Some(operation) if Self::content(operation, content_type).is_none() => {
                vec![content_type_violation()]
            }
            _ => Vec::new(),
        }
    }

    /// Checks the body of a matched request: content type and, for JSON, its schema.
    #[must_use]
    pub fn check_body(
        &self,
        matched: &Matched<'_>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Vec<Violation> {
        let Some(operation) = matched.operation else {
            return Vec::new();
        };
        if body.is_empty() {
            return if operation.body_required {
                vec![Violation {
                    check: "body",
                    location: "body".into(),
                }]
            } else {
                Vec::new()
            };
        }
        let Some(schema) = Self::content(operation, content_type) else {
            return vec![content_type_violation()];
        };
        let Some(index) = schema else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return vec![Violation {
                check: "body",
                location: "body".into(),
            }];
        };
        let mut validator = Validator {
            schemas: &self.schemas,
            steps: 0,
        };
        let mut errors = Vec::new();
        validator.check(*index, &value, 0, "", &mut errors);
        errors.truncate(MAX_VIOLATIONS);
        errors
            .into_iter()
            .map(|at| Violation {
                check: "body",
                location: format!("body{at}"),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
