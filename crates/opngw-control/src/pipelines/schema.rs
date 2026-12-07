//! Schemas of streams and sinks in Cloudflare's field types, and records checked against them
//! (ADR-0159 §1–§2).
//!
//! A record in canonical form is a JSON object with every field of the schema: integers and
//! floats as numbers, `decimal128` as a decimal string, `timestamp` as an integer in the field's
//! unit, `binary` as base64, `json` as any JSON value, `list` and `struct` as arrays and objects
//! of canonical values, missing optional fields as `null`.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;

use arrow_schema::{DataType, Field as ArrowField, Fields, Schema as ArrowSchema, TimeUnit};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Deepest nesting of `list` and `struct`.
const MAX_DEPTH: usize = 16;
/// Most fields of one schema (all levels).
const MAX_FIELDS: usize = 1000;

/// A field (Cloudflare's `SchemaField`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<Field>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<Field>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_key: Option<String>,
}

impl Field {
    /// A top-level field of a type.
    #[must_use]
    pub fn new(name: &str, kind: &str) -> Self {
        Self {
            name: Some(name.to_owned()),
            kind: kind.to_owned(),
            required: false,
            fields: None,
            items: None,
            unit: None,
            precision: None,
            scale: None,
            sql_name: None,
            metadata_key: None,
        }
    }

    /// The field's name (empty for list items).
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_deref().unwrap_or("")
    }

    /// The canonical type name (`bytes` is `binary`).
    #[must_use]
    pub fn kind(&self) -> &str {
        if self.kind == "bytes" {
            "binary"
        } else {
            &self.kind
        }
    }

    /// The unit of a timestamp (default `millisecond`).
    #[must_use]
    pub fn unit(&self) -> &str {
        self.unit.as_deref().unwrap_or("millisecond")
    }
}

/// The single field of an unstructured stream's records.
#[must_use]
pub fn unstructured() -> Vec<Field> {
    vec![Field::new("value", "json")]
}

/// Checks a schema's fields (names unique per level and SQL identifiers at the top, types known).
///
/// # Errors
///
/// The first problem, as a message.
pub fn check(fields: &[Field]) -> Result<(), String> {
    let mut count = 0;
    check_level(fields, 0, true, &mut count)
}

fn check_level(fields: &[Field], depth: usize, top: bool, count: &mut usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("schemas nest at most {MAX_DEPTH} levels"));
    }
    let mut names = HashSet::new();
    for field in fields {
        let name = field.name.as_deref().unwrap_or_default();
        if name.is_empty() {
            return Err("every field needs a name".into());
        }
        if top && !super::valid_name(name) {
            return Err(format!(
                "field name {name:?} is not a SQL identifier ([A-Za-z_][A-Za-z0-9_]*)"
            ));
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(format!("field {name:?} appears twice"));
        }
        check_field(field, depth, count)?;
    }
    Ok(())
}

fn check_field(field: &Field, depth: usize, count: &mut usize) -> Result<(), String> {
    *count += 1;
    if *count > MAX_FIELDS {
        return Err(format!("schemas have at most {MAX_FIELDS} fields"));
    }
    match field.kind() {
        "bool" | "int32" | "int64" | "uint32" | "uint64" | "float32" | "float64" | "string"
        | "json" | "binary" => Ok(()),
        "timestamp" => match field.unit() {
            "second" | "millisecond" | "microsecond" | "nanosecond" => Ok(()),
            other => Err(format!("unknown timestamp unit {other:?}")),
        },
        "decimal128" => {
            let precision = field.precision.unwrap_or(38);
            let scale = field.scale.unwrap_or(0);
            if !(1..=38).contains(&precision) || scale < 0 || scale.unsigned_abs() > precision {
                return Err(format!(
                    "decimal128 {:?} needs a precision of 1–38 and a scale of 0–precision",
                    field.name()
                ));
            }
            Ok(())
        }
        "list" => {
            let items = field
                .items
                .as_deref()
                .ok_or_else(|| format!("list {:?} needs items", field.name()))?;
            check_field(items, depth + 1, count)
        }
        "struct" => {
            let fields = field
                .fields
                .as_deref()
                .filter(|f| !f.is_empty())
                .ok_or_else(|| format!("struct {:?} needs fields", field.name()))?;
            check_level(fields, depth + 1, false, count)
        }
        other => Err(format!("unknown field type {other:?}")),
    }
}

/// A record in canonical form, or why it is invalid.
///
/// # Errors
///
/// The record is not an object or a field does not fit.
pub fn record(
    fields: &[Field],
    record: &Value,
    unstructured: bool,
) -> Result<Map<String, Value>, String> {
    let object = record
        .as_object()
        .ok_or_else(|| "a record must be a JSON object".to_owned())?;
    if unstructured {
        let mut out = Map::new();
        out.insert("value".into(), record.clone());
        return Ok(out);
    }
    object_of(fields, object)
}

fn object_of(fields: &[Field], object: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for field in fields {
        let value = object.get(field.name()).unwrap_or(&Value::Null);
        out.insert(field.name().to_owned(), value_of(field, value)?);
    }
    Ok(out)
}

/// A value in canonical form.
///
/// # Errors
///
/// The value does not fit the field.
pub fn value_of(field: &Field, value: &Value) -> Result<Value, String> {
    let bad = || {
        format!(
            "field {:?}: {value} is not a {}",
            field.name(),
            field.kind()
        )
    };
    if value.is_null() {
        return if field.required {
            Err(format!("field {:?} is required", field.name()))
        } else {
            Ok(Value::Null)
        };
    }
    match field.kind() {
        "bool" => match value {
            Value::Bool(_) => Ok(value.clone()),
            // SQL results carry booleans as integers.
            Value::Number(n) if n.as_i64() == Some(0) => Ok(Value::Bool(false)),
            Value::Number(n) if n.as_i64() == Some(1) => Ok(Value::Bool(true)),
            _ => Err(bad()),
        },
        "int32" => int(value, i64::from(i32::MIN), i64::from(i32::MAX)).ok_or_else(bad),
        "int64" => int(value, i64::MIN, i64::MAX).ok_or_else(bad),
        "uint32" => int(value, 0, i64::from(u32::MAX)).ok_or_else(bad),
        // Values above i64::MAX do not fit the batch's SQLite table.
        "uint64" => int(value, 0, i64::MAX).ok_or_else(bad),
        "float32" | "float64" => value
            .as_f64()
            .filter(|f| f.is_finite())
            .map(Value::from)
            .ok_or_else(bad),
        "string" => value.as_str().map(Value::from).ok_or_else(bad),
        "json" => Ok(value.clone()),
        "binary" => {
            let text = value.as_str().ok_or_else(bad)?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| bad())?;
            Ok(value.clone())
        }
        "decimal128" => decimal(field, value).ok_or_else(bad),
        "timestamp" => timestamp(field.unit(), value)
            .map(Value::from)
            .ok_or_else(bad),
        "list" => {
            let items = field.items.as_deref().ok_or_else(bad)?;
            // SQL results carry lists as JSON text.
            let parsed;
            let array = match value {
                Value::String(s) => {
                    parsed = serde_json::from_str::<Value>(s).map_err(|_| bad())?;
                    parsed.as_array().ok_or_else(bad)?
                }
                _ => value.as_array().ok_or_else(bad)?,
            };
            array
                .iter()
                .map(|v| value_of(items, v))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        "struct" => {
            let fields = field.fields.as_deref().unwrap_or_default();
            let object = match value {
                Value::Object(o) => o.clone(),
                // SQL results carry structs as JSON text.
                Value::String(s) => match serde_json::from_str(s) {
                    Ok(Value::Object(o)) => o,
                    _ => return Err(bad()),
                },
                _ => return Err(bad()),
            };
            object_of(fields, &object).map(Value::Object)
        }
        _ => Err(bad()),
    }
}

fn int(value: &Value, min: i64, max: i64) -> Option<Value> {
    let n = value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15)
            .map(|f| {
                #[allow(clippy::cast_possible_truncation)] // whole and below 2^53
                let n = f as i64;
                n
            })
    })?;
    (min..=max).contains(&n).then(|| Value::from(n))
}

fn decimal(field: &Field, value: &Value) -> Option<Value> {
    let text = match value {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_owned(),
        _ => return None,
    };
    let digits = text.strip_prefix('-').unwrap_or(&text);
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty() && fraction.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let scale = usize::from(field.scale.unwrap_or(0).unsigned_abs());
    let precision = usize::from(field.precision.unwrap_or(38));
    let whole = whole.trim_start_matches('0');
    if fraction.len() > scale || whole.len() + scale > precision {
        return None;
    }
    Some(Value::from(text))
}

/// Nanoseconds per unit.
fn per_unit(unit: &str) -> i128 {
    match unit {
        "second" => 1_000_000_000,
        "microsecond" => 1_000,
        "nanosecond" => 1,
        _ => 1_000_000,
    }
}

/// A timestamp as an integer in `unit`: a number already is one, a string is RFC 3339.
fn timestamp(unit: &str, value: &Value) -> Option<i64> {
    match value {
        Value::Number(_) => value.as_i64(),
        Value::String(s) => {
            let at = OffsetDateTime::parse(s, &Rfc3339).ok()?;
            i64::try_from(at.unix_timestamp_nanos() / per_unit(unit)).ok()
        }
        _ => None,
    }
}

/// A canonical timestamp as RFC 3339 (UTC).
#[must_use]
pub fn rfc3339(unit: &str, value: i64) -> Option<String> {
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * per_unit(unit)).ok()?;
    at.format(&Rfc3339).ok()
}

/// A canonical timestamp in milliseconds.
#[must_use]
pub fn millis(unit: &str, value: i64) -> i64 {
    i64::try_from(i128::from(value) * per_unit(unit) / 1_000_000).unwrap_or(value)
}

/// The SQLite column type of a field: an affinity and the field's index, so that output columns
/// that are stream columns can be traced back (`"INTEGER f3"`).
#[must_use]
pub fn decltype(field: &Field, index: usize) -> String {
    let affinity = match field.kind() {
        "bool" | "int32" | "int64" | "uint32" | "uint64" | "timestamp" => "INTEGER",
        "float32" | "float64" => "REAL",
        "binary" => "BLOB",
        _ => "TEXT",
    };
    format!("{affinity} f{index}")
}

/// The field index a column type of [`decltype`] carries.
#[must_use]
pub fn index_of(decltype: &str) -> Option<usize> {
    decltype.rsplit_once(" f")?.1.parse().ok()
}

/// Iceberg field ids by column path (`a`, `a.b`, `a.element`).
pub type Ids = std::collections::HashMap<String, i32>;

/// The Arrow schema of fields, with Iceberg field ids when `ids` is given.
#[must_use]
pub fn arrow(fields: &[Field], ids: Option<&Ids>) -> ArrowSchema {
    let fields: Vec<ArrowField> = fields
        .iter()
        .map(|f| arrow_field(f, f.name(), f.name(), ids))
        .collect();
    ArrowSchema::new(fields)
}

fn arrow_field(field: &Field, name: &str, path: &str, ids: Option<&Ids>) -> ArrowField {
    let id = ids.and_then(|ids| ids.get(path).copied());
    let data_type = match field.kind() {
        "bool" => DataType::Boolean,
        "int32" => DataType::Int32,
        "int64" => DataType::Int64,
        "uint32" => DataType::UInt32,
        "uint64" => DataType::UInt64,
        "float32" => DataType::Float32,
        "float64" => DataType::Float64,
        "decimal128" => {
            DataType::Decimal128(field.precision.unwrap_or(38), field.scale.unwrap_or(0))
        }
        "binary" => DataType::Binary,
        "timestamp" => DataType::Timestamp(
            match field.unit() {
                "second" => TimeUnit::Second,
                "microsecond" => TimeUnit::Microsecond,
                "nanosecond" => TimeUnit::Nanosecond,
                _ => TimeUnit::Millisecond,
            },
            Some(Arc::from("+00:00")),
        ),
        "list" => {
            let items = field
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            DataType::List(Arc::new(arrow_field(
                &items,
                "element",
                &format!("{path}.element"),
                ids,
            )))
        }
        "struct" => DataType::Struct(Fields::from(
            field
                .fields
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|f| arrow_field(f, f.name(), &format!("{path}.{}", f.name()), ids))
                .collect::<Vec<_>>(),
        )),
        _ => DataType::Utf8,
    };
    let arrow = ArrowField::new(name, data_type, !field.required);
    match id {
        Some(id) => arrow.with_metadata(std::collections::HashMap::from([(
            "PARQUET:field_id".to_owned(),
            id.to_string(),
        )])),
        None => arrow,
    }
}

/// A canonical value as arrow-json decodes it: `binary` as hex, `json` as its text.
#[must_use]
pub fn for_arrow(field: &Field, value: &Value) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    match field.kind() {
        "json" => Value::from(value.to_string()),
        "binary" => {
            let bytes = value
                .as_str()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                .unwrap_or_default();
            Value::from(bytes.iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            }))
        }
        "list" => {
            let items = field
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            Value::Array(value.as_array().map_or_else(Vec::new, |a| {
                a.iter().map(|v| for_arrow(&items, v)).collect()
            }))
        }
        "struct" => {
            let mut out = Map::new();
            for f in field.fields.as_deref().unwrap_or_default() {
                out.insert(
                    f.name().to_owned(),
                    for_arrow(f, value.get(f.name()).unwrap_or(&Value::Null)),
                );
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

/// A canonical value as a JSON sink writes it: timestamps as RFC 3339 or milliseconds,
/// decimals as numbers or strings (`decimal_encoding`).
#[must_use]
pub fn for_json(field: &Field, value: &Value, unix_millis: bool, decimal_strings: bool) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    match field.kind() {
        "timestamp" => value.as_i64().map_or(Value::Null, |v| {
            if unix_millis {
                Value::from(millis(field.unit(), v))
            } else {
                rfc3339(field.unit(), v).map_or(Value::Null, Value::from)
            }
        }),
        "decimal128" if !decimal_strings => value
            .as_str()
            .and_then(|s| serde_json::from_str::<serde_json::Number>(s).ok())
            .map_or_else(|| value.clone(), Value::Number),
        "list" => {
            let items = field
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            Value::Array(value.as_array().map_or_else(Vec::new, |a| {
                a.iter()
                    .map(|v| for_json(&items, v, unix_millis, decimal_strings))
                    .collect()
            }))
        }
        "struct" => {
            let mut out = Map::new();
            for f in field.fields.as_deref().unwrap_or_default() {
                out.insert(
                    f.name().to_owned(),
                    for_json(
                        f,
                        value.get(f.name()).unwrap_or(&Value::Null),
                        unix_millis,
                        decimal_strings,
                    ),
                );
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn fields() -> Vec<Field> {
        serde_json::from_value(json!([
            { "name": "id", "type": "int64", "required": true },
            { "name": "user", "type": "string" },
            { "name": "at", "type": "timestamp", "unit": "millisecond" },
            { "name": "price", "type": "decimal128", "precision": 10, "scale": 2 },
            { "name": "tags", "type": "list", "items": { "type": "string" } },
            { "name": "geo", "type": "struct", "fields": [{ "name": "lat", "type": "float64" }] },
            { "name": "raw", "type": "bytes" },
            { "name": "extra", "type": "json" }
        ]))
        .unwrap()
    }

    #[test]
    fn schemas_are_checked() {
        assert!(check(&fields()).is_ok());
        let dup: Vec<Field> = serde_json::from_value(
            json!([{ "name": "a", "type": "int32" }, { "name": "A", "type": "string" }]),
        )
        .unwrap();
        assert!(check(&dup).unwrap_err().contains("twice"));
        let bad: Vec<Field> =
            serde_json::from_value(json!([{ "name": "a", "type": "money" }])).unwrap();
        assert!(check(&bad).is_err());
        let list: Vec<Field> =
            serde_json::from_value(json!([{ "name": "a", "type": "list" }])).unwrap();
        assert!(check(&list).is_err());
    }

    #[test]
    fn records_are_normalised() {
        let out = record(
            &fields(),
            &json!({
                "id": 7, "user": "ann", "at": "2026-12-07T10:00:00Z", "price": "12.50",
                "tags": ["a"], "geo": { "lat": 1.5, "x": 1 }, "raw": "AAE=", "extra": [1], "y": 2
            }),
            false,
        )
        .unwrap();
        assert_eq!(out["at"], json!(1_796_637_600_000_i64));
        assert_eq!(out["geo"], json!({ "lat": 1.5 }));
        assert!(out.get("y").is_none());
        assert_eq!(out["price"], json!("12.50"));
        // Required, ranges, types.
        assert!(record(&fields(), &json!({ "user": "x" }), false).is_err());
        assert!(record(&fields(), &json!({ "id": "7" }), false).is_err());
        assert!(record(&fields(), &json!({ "id": 1, "price": "1.234" }), false).is_err());
        assert!(record(&fields(), &json!({ "id": 1, "raw": "not base64!" }), false).is_err());
        assert!(record(&fields(), &json!([1]), false).is_err());
        // Unstructured records keep the object whole.
        let raw = record(&[], &json!({ "a": 1 }), true).unwrap();
        assert_eq!(raw["value"], json!({ "a": 1 }));
    }

    #[test]
    fn values_for_writers() {
        let f = fields();
        assert_eq!(for_arrow(&f[6], &json!("AAE=")), json!("0001"));
        assert_eq!(for_arrow(&f[7], &json!([1])), json!("[1]"));
        assert_eq!(
            for_json(&f[2], &json!(1_796_637_600_000_i64), false, false),
            json!("2026-12-07T10:00:00Z")
        );
        assert_eq!(for_json(&f[3], &json!("12.50"), false, false), json!(12.50));
        assert_eq!(index_of(&decltype(&f[3], 3)), Some(3));
        let ids = Ids::from([(f[0].name().to_owned(), 7)]);
        let schema = arrow(&f, Some(&ids));
        assert_eq!(schema.field(0).metadata()["PARQUET:field_id"], "7");
        assert!(schema.field(1).metadata().is_empty());
    }
}
