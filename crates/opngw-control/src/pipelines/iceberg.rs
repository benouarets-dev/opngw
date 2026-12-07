//! Apache Iceberg table metadata (format version 2) as the catalog keeps it (ADR-0159 §5): new
//! tables, commits (requirements and updates of the REST catalog specification), Iceberg schemas
//! of pipeline fields, and the Avro manifests of appends.

use std::collections::HashMap;

use apache_avro::types::{Record, Value as Avro};
use apache_avro::{Reader, Schema as AvroSchema, Writer};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::schema::Field;

/// Why a commit was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitError {
    /// A requirement failed: someone else committed first (`409`).
    Conflict(String),
    /// The request is not understood (`400`).
    Invalid(String),
}

impl std::fmt::Display for CommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(m) | Self::Invalid(m) => f.write_str(m),
        }
    }
}

fn invalid(m: impl Into<String>) -> CommitError {
    CommitError::Invalid(m.into())
}

fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// The largest field id of a schema (all levels).
#[must_use]
pub fn max_field_id(schema: &Value) -> i64 {
    fn walk(t: &Value, max: &mut i64) {
        match t {
            Value::Object(o) => {
                for key in ["id", "element-id", "key-id", "value-id"] {
                    if let Some(id) = o.get(key).and_then(Value::as_i64) {
                        *max = (*max).max(id);
                    }
                }
                for v in o.values() {
                    walk(v, max);
                }
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, max)),
            _ => {}
        }
    }
    let mut max = 0;
    walk(schema, &mut max);
    max
}

/// The largest partition field id of a spec (999 when it has none).
fn max_partition_id(spec: &Value) -> i64 {
    spec.get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| f.get("field-id").and_then(Value::as_i64))
        .fold(999, i64::max)
}

/// Metadata of a new table at `location`.
///
/// # Errors
///
/// The schema is not a struct.
pub fn new_metadata(
    location: &str,
    schema: &Value,
    spec: Option<&Value>,
    order: Option<&Value>,
    properties: Option<&Value>,
) -> Result<Value, CommitError> {
    if schema.get("type").and_then(Value::as_str) != Some("struct") {
        return Err(invalid("schema must be a struct"));
    }
    let mut schema = schema.clone();
    schema["schema-id"] = json!(0);
    let mut spec = spec
        .filter(|s| !s.is_null())
        .cloned()
        .unwrap_or_else(|| json!({ "fields": [] }));
    spec["spec-id"] = json!(0);
    let mut order = order
        .filter(|s| !s.is_null())
        .cloned()
        .unwrap_or_else(|| json!({ "fields": [] }));
    let unsorted = order
        .get("fields")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    order["order-id"] = json!(i32::from(!unsorted));
    Ok(json!({
        "format-version": 2,
        "table-uuid": Uuid::new_v4().to_string(),
        "location": location.trim_end_matches('/'),
        "last-sequence-number": 0,
        "last-updated-ms": now_ms(),
        "last-column-id": max_field_id(&schema),
        "current-schema-id": 0,
        "schemas": [schema],
        "default-spec-id": 0,
        "partition-specs": [spec.clone()],
        "last-partition-id": max_partition_id(&spec),
        "default-sort-order-id": order["order-id"],
        "sort-orders": [order],
        "properties": properties.filter(|p| p.is_object()).cloned().unwrap_or_else(|| json!({})),
        "current-snapshot-id": -1,
        "refs": {},
        "snapshots": [],
        "statistics": [],
        "snapshot-log": [],
        "metadata-log": [],
    }))
}

fn current_snapshot(metadata: &Value) -> Option<i64> {
    metadata
        .pointer("/refs/main/snapshot-id")
        .and_then(Value::as_i64)
        .or_else(|| {
            metadata
                .get("current-snapshot-id")
                .and_then(Value::as_i64)
                .filter(|id| *id >= 0)
        })
}

/// Checks a commit's requirements against the current metadata (`None`: the table does not
/// exist).
///
/// # Errors
///
/// The first requirement that fails.
pub fn check(metadata: Option<&Value>, requirements: &[Value]) -> Result<(), CommitError> {
    for r in requirements {
        let kind = r.get("type").and_then(Value::as_str).unwrap_or_default();
        if kind == "assert-create" {
            if metadata.is_some() {
                return Err(CommitError::Conflict("the table exists already".into()));
            }
            continue;
        }
        let Some(m) = metadata else {
            return Err(CommitError::Conflict("the table does not exist".into()));
        };
        let same = |member: &str, key: &str| {
            let want = r.get(key).cloned().unwrap_or(Value::Null);
            if m.get(member).cloned().unwrap_or(Value::Null) == want {
                Ok(())
            } else {
                Err(CommitError::Conflict(format!(
                    "{kind} failed: {member} changed"
                )))
            }
        };
        match kind {
            "assert-table-uuid" => same("table-uuid", "uuid")?,
            "assert-ref-snapshot-id" => {
                let name = r.get("ref").and_then(Value::as_str).unwrap_or("main");
                let have = m
                    .pointer(&format!("/refs/{name}/snapshot-id"))
                    .and_then(Value::as_i64)
                    .or_else(|| (name == "main").then(|| current_snapshot(m)).flatten());
                let want = r.get("snapshot-id").and_then(Value::as_i64);
                if have != want {
                    return Err(CommitError::Conflict(format!(
                        "assert-ref-snapshot-id failed: {name} is at {have:?}"
                    )));
                }
            }
            "assert-last-assigned-field-id" => same("last-column-id", "last-assigned-field-id")?,
            "assert-current-schema-id" => same("current-schema-id", "current-schema-id")?,
            "assert-last-assigned-partition-id" => {
                same("last-partition-id", "last-assigned-partition-id")?;
            }
            "assert-default-spec-id" => same("default-spec-id", "default-spec-id")?,
            "assert-default-sort-order-id" => {
                same("default-sort-order-id", "default-sort-order-id")?;
            }
            other => return Err(invalid(format!("unknown requirement {other:?}"))),
        }
    }
    Ok(())
}

fn array<'a>(m: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    if !m.get(key).is_some_and(Value::is_array) {
        m[key] = json!([]);
    }
    m[key].as_array_mut().unwrap_or_else(|| unreachable!())
}

fn last_id(m: &Value, list: &str, key: &str) -> i64 {
    m.get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.get(key).and_then(Value::as_i64))
        .max()
        .unwrap_or(-1)
}

/// Applies a commit's updates to metadata.
///
/// # Errors
///
/// An update is unknown or does not fit.
#[allow(clippy::too_many_lines)] // one arm per update of the specification
pub fn apply(metadata: &Value, updates: &[Value]) -> Result<Value, CommitError> {
    let mut m = metadata.clone();
    let mut last_schema = None;
    let mut last_spec = None;
    let mut last_order = None;
    for u in updates {
        let action = u.get("action").and_then(Value::as_str).unwrap_or_default();
        match action {
            "assign-uuid" => m["table-uuid"] = u.get("uuid").cloned().unwrap_or(Value::Null),
            "upgrade-format-version" => {
                let v = u.get("format-version").and_then(Value::as_i64).unwrap_or(2);
                if v != 2 {
                    return Err(invalid("this catalog keeps format version 2"));
                }
            }
            "add-schema" => {
                let mut schema = u.get("schema").cloned().ok_or_else(|| invalid("schema"))?;
                let id = last_id(&m, "schemas", "schema-id") + 1;
                schema["schema-id"] = json!(id);
                let last = u
                    .get("last-column-id")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| max_field_id(&schema));
                let current = m.get("last-column-id").and_then(Value::as_i64).unwrap_or(0);
                m["last-column-id"] = json!(current.max(last).max(max_field_id(&schema)));
                array(&mut m, "schemas").push(schema);
                last_schema = Some(id);
            }
            "set-current-schema" => {
                let id = u.get("schema-id").and_then(Value::as_i64).unwrap_or(-1);
                let id = if id == -1 {
                    last_schema
                        .ok_or_else(|| invalid("set-current-schema -1 without add-schema"))?
                } else {
                    id
                };
                m["current-schema-id"] = json!(id);
            }
            "add-spec" => {
                let mut spec = u.get("spec").cloned().ok_or_else(|| invalid("spec"))?;
                let id = last_id(&m, "partition-specs", "spec-id") + 1;
                spec["spec-id"] = json!(id);
                let last = m
                    .get("last-partition-id")
                    .and_then(Value::as_i64)
                    .unwrap_or(999);
                m["last-partition-id"] = json!(last.max(max_partition_id(&spec)));
                array(&mut m, "partition-specs").push(spec);
                last_spec = Some(id);
            }
            "set-default-spec" => {
                let id = u.get("spec-id").and_then(Value::as_i64).unwrap_or(-1);
                m["default-spec-id"] = json!(if id == -1 {
                    last_spec.ok_or_else(|| invalid("set-default-spec -1 without add-spec"))?
                } else {
                    id
                });
            }
            "add-sort-order" => {
                let mut order = u
                    .get("sort-order")
                    .cloned()
                    .ok_or_else(|| invalid("sort-order"))?;
                let id = last_id(&m, "sort-orders", "order-id").max(0) + 1;
                order["order-id"] = json!(id);
                array(&mut m, "sort-orders").push(order);
                last_order = Some(id);
            }
            "set-default-sort-order" => {
                let id = u.get("sort-order-id").and_then(Value::as_i64).unwrap_or(-1);
                m["default-sort-order-id"] = json!(if id == -1 {
                    last_order.ok_or_else(|| invalid("set-default-sort-order -1 without add"))?
                } else {
                    id
                });
            }
            "add-snapshot" => {
                let snapshot = u
                    .get("snapshot")
                    .cloned()
                    .ok_or_else(|| invalid("snapshot"))?;
                let seq = snapshot
                    .get("sequence-number")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let last = m
                    .get("last-sequence-number")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if seq <= last && seq != 0 {
                    return Err(CommitError::Conflict(format!(
                        "sequence number {seq} is not above {last}"
                    )));
                }
                m["last-sequence-number"] = json!(last.max(seq));
                array(&mut m, "snapshots").push(snapshot);
            }
            "set-snapshot-ref" => {
                let name = u
                    .get("ref-name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("ref-name"))?;
                let id = u
                    .get("snapshot-id")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| invalid("snapshot-id"))?;
                let mut reference = u.clone();
                if let Some(o) = reference.as_object_mut() {
                    o.remove("action");
                    o.remove("ref-name");
                }
                if !m.get("refs").is_some_and(Value::is_object) {
                    m["refs"] = json!({});
                }
                m["refs"][name] = reference;
                if name == "main" {
                    m["current-snapshot-id"] = json!(id);
                    let at = m
                        .get("snapshots")
                        .and_then(Value::as_array)
                        .and_then(|s| {
                            s.iter()
                                .find(|s| s.get("snapshot-id").and_then(Value::as_i64) == Some(id))
                        })
                        .and_then(|s| s.get("timestamp-ms").cloned())
                        .unwrap_or_else(|| json!(now_ms()));
                    array(&mut m, "snapshot-log")
                        .push(json!({ "snapshot-id": id, "timestamp-ms": at }));
                }
            }
            "remove-snapshots" => {
                let ids: Vec<i64> = u
                    .get("snapshot-ids")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_i64)
                    .collect();
                array(&mut m, "snapshots").retain(|s| {
                    !s.get("snapshot-id")
                        .and_then(Value::as_i64)
                        .is_some_and(|id| ids.contains(&id))
                });
                array(&mut m, "snapshot-log").retain(|s| {
                    !s.get("snapshot-id")
                        .and_then(Value::as_i64)
                        .is_some_and(|id| ids.contains(&id))
                });
            }
            "remove-snapshot-ref" => {
                let name = u
                    .get("ref-name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if let Some(refs) = m.get_mut("refs").and_then(Value::as_object_mut) {
                    refs.remove(name);
                }
                if name == "main" {
                    m["current-snapshot-id"] = json!(-1);
                }
            }
            "set-location" => {
                m["location"] = u
                    .get("location")
                    .cloned()
                    .ok_or_else(|| invalid("location"))?;
            }
            "set-properties" => {
                let updates = u
                    .get("updates")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if !m.get("properties").is_some_and(Value::is_object) {
                    m["properties"] = json!({});
                }
                for (k, v) in updates {
                    m["properties"][k] = v;
                }
            }
            "remove-properties" => {
                let removals: Vec<String> = u
                    .get("removals")
                    .and_then(|r| serde_json::from_value(r.clone()).ok())
                    .unwrap_or_default();
                if let Some(p) = m.get_mut("properties").and_then(Value::as_object_mut) {
                    for k in removals {
                        p.remove(&k);
                    }
                }
            }
            "set-statistics" => {
                let stats = u
                    .get("statistics")
                    .cloned()
                    .ok_or_else(|| invalid("statistics"))?;
                let id = stats.get("snapshot-id").cloned();
                let list = array(&mut m, "statistics");
                list.retain(|s| s.get("snapshot-id").cloned() != id);
                list.push(stats);
            }
            "remove-statistics" => {
                let id = u.get("snapshot-id").cloned();
                array(&mut m, "statistics").retain(|s| s.get("snapshot-id").cloned() != id);
            }
            other => return Err(invalid(format!("unknown update {other:?}"))),
        }
    }
    m["last-updated-ms"] = json!(now_ms());
    Ok(m)
}

/// Where the next metadata file of a table goes, after `previous` (none for a new table), with
/// the metadata log extended.
#[must_use]
pub fn next_location(metadata: &mut Value, previous: Option<&str>) -> String {
    if let Some(previous) = previous {
        let at = metadata
            .get("last-updated-ms")
            .cloned()
            .unwrap_or_else(|| json!(now_ms()));
        array(metadata, "metadata-log")
            .push(json!({ "metadata-file": previous, "timestamp-ms": at }));
    }
    let version = metadata
        .get("metadata-log")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
        + 1;
    format!(
        "{}/metadata/{version:05}-{}.metadata.json",
        metadata
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        Uuid::new_v4()
    )
}

// ------------------------------------------------------------------- pipeline fields

/// The Iceberg type of a field (`json` as string, unsigned as long, timestamps in µs).
fn iceberg_type(field: &Field, next: &mut i64) -> Value {
    match field.kind() {
        "bool" => json!("boolean"),
        "int32" => json!("int"),
        "int64" | "uint32" | "uint64" => json!("long"),
        "float32" => json!("float"),
        "float64" => json!("double"),
        "decimal128" => json!(format!(
            "decimal({}, {})",
            field.precision.unwrap_or(38),
            field.scale.unwrap_or(0)
        )),
        "binary" => json!("binary"),
        "timestamp" => json!("timestamptz"),
        "list" => {
            *next += 1;
            let id = *next;
            let items = field
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            json!({ "type": "list", "element-id": id, "element-required": items.required,
                    "element": iceberg_type(&items, next) })
        }
        "struct" => {
            json!({ "type": "struct", "fields": struct_fields(field.fields.as_deref().unwrap_or_default(), next) })
        }
        _ => json!("string"),
    }
}

fn struct_fields(fields: &[Field], next: &mut i64) -> Vec<Value> {
    fields
        .iter()
        .map(|f| {
            *next += 1;
            let id = *next;
            json!({ "id": id, "name": f.name(), "required": f.required, "type": iceberg_type(f, next) })
        })
        .collect()
}

/// The Iceberg schema of pipeline fields (ids from 1, depth first).
#[must_use]
pub fn schema_of(fields: &[Field]) -> Value {
    let mut next = 0;
    json!({ "type": "struct", "schema-id": 0, "fields": struct_fields(fields, &mut next) })
}

/// Pipeline fields as an Iceberg table stores them: unsigned as `int64`, timestamps in µs.
#[must_use]
pub fn stored_fields(fields: &[Field]) -> Vec<Field> {
    fields.iter().map(stored).collect()
}

fn stored(f: &Field) -> Field {
    let mut f = f.clone();
    match f.kind() {
        "uint32" | "uint64" => f.kind = "int64".into(),
        "timestamp" => f.unit = Some("microsecond".into()),
        "list" => f.items = f.items.as_deref().map(|i| Box::new(stored(i))),
        "struct" => f.fields = f.fields.as_deref().map(stored_fields),
        _ => {}
    }
    f
}

/// Canonical values of `from` as the fields of [`stored_fields`] keep them.
#[must_use]
pub fn stored_value(from: &Field, value: &Value) -> Value {
    match (from.kind(), value) {
        ("timestamp", Value::Number(n)) => {
            let factor: i64 = match from.unit.as_deref().unwrap_or("millisecond") {
                "second" => 1_000_000,
                "microsecond" => 1,
                "nanosecond" => return json!(n.as_i64().unwrap_or(0) / 1000),
                _ => 1000,
            };
            json!(n.as_i64().unwrap_or(0).saturating_mul(factor))
        }
        ("list", Value::Array(a)) => {
            let items = from
                .items
                .as_deref()
                .cloned()
                .unwrap_or_else(|| Field::new("", "json"));
            Value::Array(a.iter().map(|v| stored_value(&items, v)).collect())
        }
        ("struct", Value::Object(o)) => {
            let mut out = Map::new();
            for f in from.fields.as_deref().unwrap_or_default() {
                out.insert(
                    f.name().to_owned(),
                    stored_value(f, o.get(f.name()).unwrap_or(&Value::Null)),
                );
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

/// Field ids of a schema by path (`a`, `a.b`, `a.element`).
#[must_use]
pub fn ids(schema: &Value) -> HashMap<String, i32> {
    fn walk(t: &Value, path: &str, out: &mut HashMap<String, i32>) {
        match t.get("type").and_then(Value::as_str) {
            Some("struct") => {
                for f in t
                    .get("fields")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let name = f.get("name").and_then(Value::as_str).unwrap_or_default();
                    let p = if path.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{path}.{name}")
                    };
                    if let Some(id) = f.get("id").and_then(Value::as_i64) {
                        out.insert(p.clone(), i32::try_from(id).unwrap_or(0));
                    }
                    if let Some(ty) = f.get("type") {
                        walk(ty, &p, out);
                    }
                }
            }
            Some("list") => {
                let p = format!("{path}.element");
                if let Some(id) = t.get("element-id").and_then(Value::as_i64) {
                    out.insert(p.clone(), i32::try_from(id).unwrap_or(0));
                }
                if let Some(e) = t.get("element") {
                    walk(e, &p, out);
                }
            }
            _ => {}
        }
    }
    let mut out = HashMap::new();
    walk(schema, "", &mut out);
    out
}

/// The current schema of table metadata.
#[must_use]
pub fn current_schema(metadata: &Value) -> Option<&Value> {
    let id = metadata
        .get("current-schema-id")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    metadata
        .get("schemas")
        .and_then(Value::as_array)?
        .iter()
        .find(|s| s.get("schema-id").and_then(Value::as_i64) == Some(id))
}

/// The current snapshot of table metadata.
#[must_use]
pub fn snapshot(metadata: &Value) -> Option<&Value> {
    let id = current_snapshot(metadata)?;
    metadata
        .get("snapshots")
        .and_then(Value::as_array)?
        .iter()
        .find(|s| s.get("snapshot-id").and_then(Value::as_i64) == Some(id))
}

// ------------------------------------------------------------------------- manifests

const MANIFEST_FILE: &str = r#"{"type":"record","name":"manifest_file","fields":[
{"name":"manifest_path","type":"string","field-id":500},
{"name":"manifest_length","type":"long","field-id":501},
{"name":"partition_spec_id","type":"int","field-id":502},
{"name":"content","type":"int","field-id":517},
{"name":"sequence_number","type":"long","field-id":515},
{"name":"min_sequence_number","type":"long","field-id":516},
{"name":"added_snapshot_id","type":"long","field-id":503},
{"name":"added_files_count","type":"int","field-id":504},
{"name":"existing_files_count","type":"int","field-id":505},
{"name":"deleted_files_count","type":"int","field-id":506},
{"name":"added_rows_count","type":"long","field-id":512},
{"name":"existing_rows_count","type":"long","field-id":513},
{"name":"deleted_rows_count","type":"long","field-id":514},
{"name":"partitions","type":["null",{"type":"array","items":{"type":"record","name":"r508","fields":[
  {"name":"contains_null","type":"boolean","field-id":509},
  {"name":"contains_nan","type":["null","boolean"],"field-id":518},
  {"name":"lower_bound","type":["null","bytes"],"field-id":510},
  {"name":"upper_bound","type":["null","bytes"],"field-id":511}]},"element-id":508}],"default":null,"field-id":507},
{"name":"key_metadata","type":["null","bytes"],"default":null,"field-id":519}]}"#;

const MANIFEST_ENTRY: &str = r#"{"type":"record","name":"manifest_entry","fields":[
{"name":"status","type":"int","field-id":0},
{"name":"snapshot_id","type":["null","long"],"default":null,"field-id":1},
{"name":"sequence_number","type":["null","long"],"default":null,"field-id":3},
{"name":"file_sequence_number","type":["null","long"],"default":null,"field-id":4},
{"name":"data_file","type":{"type":"record","name":"r2","fields":[
  {"name":"content","type":"int","field-id":134},
  {"name":"file_path","type":"string","field-id":100},
  {"name":"file_format","type":"string","field-id":101},
  {"name":"partition","type":{"type":"record","name":"r102","fields":[]},"field-id":102},
  {"name":"record_count","type":"long","field-id":103},
  {"name":"file_size_in_bytes","type":"long","field-id":104},
  {"name":"key_metadata","type":["null","bytes"],"default":null,"field-id":131},
  {"name":"split_offsets","type":["null",{"type":"array","items":"long","element-id":133}],"default":null,"field-id":132},
  {"name":"sort_order_id","type":["null","int"],"default":null,"field-id":140}]},"field-id":2}]}"#;

/// A data file of an append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFile {
    pub path: String,
    pub records: i64,
    pub size: i64,
}

/// An entry of a manifest list, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    pub length: i64,
    pub spec_id: i32,
    /// 0 data, 1 deletes.
    pub content: i32,
    pub sequence_number: i64,
    pub min_sequence_number: i64,
    pub added_snapshot_id: i64,
    pub added_files: i32,
    pub existing_files: i32,
    pub deleted_files: i32,
    pub added_rows: i64,
    pub existing_rows: i64,
    pub deleted_rows: i64,
}

fn avro_err(e: impl std::fmt::Display) -> String {
    format!("avro: {e}")
}

/// A manifest of data files added by `snapshot` (status ADDED, sequence numbers inherited).
///
/// # Errors
///
/// Encoding failed.
pub fn write_manifest(
    schema: &Value,
    spec: &Value,
    snapshot: i64,
    files: &[DataFile],
) -> Result<Vec<u8>, String> {
    let avro = AvroSchema::parse_str(MANIFEST_ENTRY).map_err(avro_err)?;
    let mut writer = Writer::new(&avro, Vec::new()).map_err(avro_err)?;
    let meta = [
        ("schema", schema.to_string()),
        (
            "schema-id",
            schema
                .get("schema-id")
                .map_or("0".into(), ToString::to_string),
        ),
        (
            "partition-spec",
            spec.get("fields")
                .cloned()
                .unwrap_or_else(|| json!([]))
                .to_string(),
        ),
        (
            "partition-spec-id",
            spec.get("spec-id").map_or("0".into(), ToString::to_string),
        ),
        ("format-version", "2".into()),
        ("content", "data".into()),
    ];
    for (k, v) in meta {
        writer.add_user_metadata(k.into(), v).map_err(avro_err)?;
    }
    let file_schema = match &avro {
        AvroSchema::Record(r) => r.fields[4].schema.clone(),
        _ => return Err("manifest schema".into()),
    };
    for f in files {
        let mut data = Record::new(&file_schema).ok_or("data_file schema")?;
        data.put("content", Avro::Int(0));
        data.put("file_path", Avro::String(f.path.clone()));
        data.put("file_format", Avro::String("PARQUET".into()));
        data.put("partition", Avro::Record(Vec::new()));
        data.put("record_count", Avro::Long(f.records));
        data.put("file_size_in_bytes", Avro::Long(f.size));
        data.put("key_metadata", Avro::Union(0, Box::new(Avro::Null)));
        data.put("split_offsets", Avro::Union(0, Box::new(Avro::Null)));
        data.put("sort_order_id", Avro::Union(0, Box::new(Avro::Null)));
        let mut entry = Record::new(writer.schema()).ok_or("manifest_entry schema")?;
        entry.put("status", Avro::Int(1));
        entry.put(
            "snapshot_id",
            Avro::Union(1, Box::new(Avro::Long(snapshot))),
        );
        entry.put("sequence_number", Avro::Union(0, Box::new(Avro::Null)));
        entry.put("file_sequence_number", Avro::Union(0, Box::new(Avro::Null)));
        entry.put("data_file", data);
        writer.append_value(entry).map_err(avro_err)?;
    }
    writer.into_inner().map_err(avro_err)
}

/// A manifest list.
///
/// # Errors
///
/// Encoding failed.
pub fn write_manifest_list(
    snapshot: i64,
    parent: Option<i64>,
    sequence: i64,
    manifests: &[ManifestFile],
) -> Result<Vec<u8>, String> {
    let avro = AvroSchema::parse_str(MANIFEST_FILE).map_err(avro_err)?;
    let mut writer = Writer::new(&avro, Vec::new()).map_err(avro_err)?;
    writer
        .add_user_metadata("snapshot-id".into(), snapshot.to_string())
        .map_err(avro_err)?;
    writer
        .add_user_metadata(
            "parent-snapshot-id".into(),
            parent.map_or_else(|| "null".into(), |p| p.to_string()),
        )
        .map_err(avro_err)?;
    writer
        .add_user_metadata("sequence-number".into(), sequence.to_string())
        .map_err(avro_err)?;
    writer
        .add_user_metadata("format-version".into(), "2")
        .map_err(avro_err)?;
    for m in manifests {
        let mut r = Record::new(writer.schema()).ok_or("manifest_file schema")?;
        r.put("manifest_path", Avro::String(m.path.clone()));
        r.put("manifest_length", Avro::Long(m.length));
        r.put("partition_spec_id", Avro::Int(m.spec_id));
        r.put("content", Avro::Int(m.content));
        r.put("sequence_number", Avro::Long(m.sequence_number));
        r.put("min_sequence_number", Avro::Long(m.min_sequence_number));
        r.put("added_snapshot_id", Avro::Long(m.added_snapshot_id));
        r.put("added_files_count", Avro::Int(m.added_files));
        r.put("existing_files_count", Avro::Int(m.existing_files));
        r.put("deleted_files_count", Avro::Int(m.deleted_files));
        r.put("added_rows_count", Avro::Long(m.added_rows));
        r.put("existing_rows_count", Avro::Long(m.existing_rows));
        r.put("deleted_rows_count", Avro::Long(m.deleted_rows));
        r.put("partitions", Avro::Union(0, Box::new(Avro::Null)));
        r.put("key_metadata", Avro::Union(0, Box::new(Avro::Null)));
        writer.append_value(r).map_err(avro_err)?;
    }
    writer.into_inner().map_err(avro_err)
}

/// Fields of an Avro record by name (unions unwrapped).
fn fields(value: Avro) -> HashMap<String, Avro> {
    match value {
        Avro::Record(fields) => fields
            .into_iter()
            .map(|(k, v)| {
                let v = match v {
                    Avro::Union(_, inner) => *inner,
                    v => v,
                };
                (k, v)
            })
            .collect(),
        _ => HashMap::new(),
    }
}

fn long(f: &HashMap<String, Avro>, names: &[&str]) -> i64 {
    names
        .iter()
        .find_map(|n| match f.get(*n) {
            Some(Avro::Long(v)) => Some(*v),
            Some(Avro::Int(v)) => Some(i64::from(*v)),
            _ => None,
        })
        .unwrap_or(0)
}

fn int(f: &HashMap<String, Avro>, names: &[&str]) -> i32 {
    i32::try_from(long(f, names)).unwrap_or(0)
}

fn text(f: &HashMap<String, Avro>, name: &str) -> String {
    match f.get(name) {
        Some(Avro::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Reads a manifest list (any writer, null, deflate or snappy codec; v1 names too).
///
/// # Errors
///
/// The file is not Avro or uses another codec.
pub fn read_manifest_list(bytes: &[u8]) -> Result<Vec<ManifestFile>, String> {
    let reader = Reader::new(bytes).map_err(avro_err)?;
    let mut out = Vec::new();
    for value in reader {
        let f = fields(value.map_err(avro_err)?);
        out.push(ManifestFile {
            path: text(&f, "manifest_path"),
            length: long(&f, &["manifest_length"]),
            spec_id: int(&f, &["partition_spec_id"]),
            content: int(&f, &["content"]),
            sequence_number: long(&f, &["sequence_number"]),
            min_sequence_number: long(&f, &["min_sequence_number"]),
            added_snapshot_id: long(&f, &["added_snapshot_id"]),
            added_files: int(&f, &["added_files_count", "added_data_files_count"]),
            existing_files: int(&f, &["existing_files_count", "existing_data_files_count"]),
            deleted_files: int(&f, &["deleted_files_count", "deleted_data_files_count"]),
            added_rows: long(&f, &["added_rows_count"]),
            existing_rows: long(&f, &["existing_rows_count"]),
            deleted_rows: long(&f, &["deleted_rows_count"]),
        });
    }
    Ok(out)
}

/// A live entry of a manifest: a data (0) or delete (1, 2) file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub content: i32,
    pub path: String,
    pub format: String,
    pub records: i64,
    pub size: i64,
}

/// The live (not deleted) entries of a manifest.
///
/// # Errors
///
/// The file is not Avro or uses another codec.
pub fn read_manifest(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let reader = Reader::new(bytes).map_err(avro_err)?;
    let mut out = Vec::new();
    for value in reader {
        let f = fields(value.map_err(avro_err)?);
        if long(&f, &["status"]) == 2 {
            continue;
        }
        let Some(data) = f.get("data_file").cloned() else {
            continue;
        };
        let d = fields(data);
        out.push(Entry {
            content: int(&d, &["content"]),
            path: text(&d, "file_path"),
            format: text(&d, "file_format"),
            records: long(&d, &["record_count"]),
            size: long(&d, &["file_size_in_bytes"]),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> Vec<Field> {
        serde_json::from_value(json!([
            { "name": "id", "type": "int64", "required": true },
            { "name": "at", "type": "timestamp" },
            { "name": "tags", "type": "list", "items": { "type": "string" } },
            { "name": "geo", "type": "struct", "fields": [{ "name": "lat", "type": "float64" }] },
            { "name": "n", "type": "uint32" }
        ]))
        .unwrap()
    }

    #[test]
    fn schemas_of_fields_have_ids() {
        let schema = schema_of(&fields());
        let ids = ids(&schema);
        assert_eq!(ids["id"], 1);
        assert_eq!(ids["tags"], 3);
        assert_eq!(ids["tags.element"], 4);
        assert_eq!(ids["geo.lat"], 6);
        assert_eq!(max_field_id(&schema), 7);
        assert_eq!(schema["fields"][1]["type"], json!("timestamptz"));
        assert_eq!(schema["fields"][4]["type"], json!("long"));
        let stored = stored_fields(&fields());
        assert_eq!(stored[1].unit.as_deref(), Some("microsecond"));
        assert_eq!(stored_value(&fields()[1], &json!(5)), json!(5000));
    }

    #[test]
    fn commits_check_requirements_and_apply_updates() {
        let m = new_metadata("s3://b/t", &schema_of(&fields()), None, None, None).unwrap();
        assert_eq!(m["last-column-id"], json!(7));
        assert!(check(Some(&m), &[json!({ "type": "assert-create" })]).is_err());
        assert!(check(None, &[json!({ "type": "assert-create" })]).is_ok());
        let main = json!({ "type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": null });
        assert!(check(Some(&m), std::slice::from_ref(&main)).is_ok());
        let snapshot = json!({ "snapshot-id": 7, "sequence-number": 1, "timestamp-ms": 1,
                               "manifest-list": "s3://b/t/metadata/snap.avro",
                               "summary": { "operation": "append" }, "schema-id": 0 });
        let next = apply(&m, &[
            json!({ "action": "add-snapshot", "snapshot": snapshot }),
            json!({ "action": "set-snapshot-ref", "ref-name": "main", "type": "branch", "snapshot-id": 7 }),
            json!({ "action": "set-properties", "updates": { "a": "b" } }),
        ])
        .unwrap();
        assert_eq!(next["current-snapshot-id"], json!(7));
        assert_eq!(next["refs"]["main"]["snapshot-id"], json!(7));
        assert_eq!(snapshot_of(&next), Some(7));
        assert!(check(Some(&next), &[main]).is_err());
        assert!(apply(&m, &[json!({ "action": "explode" })]).is_err());
        let mut next = next;
        let loc = next_location(&mut next, Some("s3://b/t/metadata/00001-x.metadata.json"));
        assert!(loc.starts_with("s3://b/t/metadata/00002-"), "{loc}");
    }

    fn snapshot_of(m: &Value) -> Option<i64> {
        snapshot(m)
            .and_then(|s| s.get("snapshot-id"))
            .and_then(Value::as_i64)
    }

    #[test]
    fn manifests_round_trip() {
        let schema = schema_of(&fields());
        let bytes = write_manifest(
            &schema,
            &json!({ "spec-id": 0, "fields": [] }),
            7,
            &[DataFile {
                path: "s3://b/t/data/a.parquet".into(),
                records: 3,
                size: 100,
            }],
        )
        .unwrap();
        let entries = read_manifest(&bytes).unwrap();
        assert_eq!(entries[0].path, "s3://b/t/data/a.parquet");
        assert_eq!(entries[0].records, 3);
        let header = String::from_utf8_lossy(&bytes[..bytes.len().min(4000)]).into_owned();
        assert!(
            header.contains("\"field-id\":100"),
            "the header keeps field ids"
        );
        let list = vec![ManifestFile {
            path: "s3://b/t/metadata/m.avro".into(),
            length: i64::try_from(bytes.len()).unwrap(),
            spec_id: 0,
            content: 0,
            sequence_number: 1,
            min_sequence_number: 1,
            added_snapshot_id: 7,
            added_files: 1,
            existing_files: 0,
            deleted_files: 0,
            added_rows: 3,
            existing_rows: 0,
            deleted_rows: 0,
        }];
        let bytes = write_manifest_list(7, None, 1, &list).unwrap();
        assert_eq!(read_manifest_list(&bytes).unwrap(), list);
    }
}
