//! Rolls each pipeline's staged records into one file of its sink (ADR-0159 §4); runs on the
//! jobs lease holder.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use super::schema::{self, Field};
use super::{Unavailable, batch, catalog, files, iceberg};
use crate::api::AppState;
use crate::bucket_objects::{BucketClient, BucketObjectEntry};
use crate::store::pipelines::{Kind, Object, Pipeline};

/// How often the roller looks.
const INTERVAL: Duration = Duration::from_secs(5);
/// Default `rolling_policy.interval_seconds` (Wrangler's).
pub const DEFAULT_INTERVAL: u64 = 300;
/// Default `partitioning.time_pattern` (Wrangler's).
pub const DEFAULT_PATTERN: &str = "year=%Y/month=%m/day=%d";

/// The loop.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        run_once(&state, now_ms()).await;
    }
}

fn now_ms() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// One pass at time `now` (milliseconds; tests pass a later one); returns the files written.
pub async fn run_once(state: &AppState, now: i64) -> usize {
    let Ok(db) = super::db(state) else {
        return 0;
    };
    let Ok(pipelines) = db.all_pipelines().await else {
        return 0;
    };
    let mut clients: HashMap<Uuid, BucketClient> = HashMap::new();
    let mut written = 0;
    for pipeline in pipelines {
        let client = match clients.get(&pipeline.tenant) {
            Some(c) => c.clone(),
            None => match super::bucket_client(state, pipeline.tenant).await {
                Ok(c) => {
                    clients.insert(pipeline.tenant, c.clone());
                    c
                }
                Err(_) => continue,
            },
        };
        match roll(state, &client, &pipeline, now).await {
            Ok(0) => {}
            Ok(n) => {
                written += n;
                let _ = db.record_roll(&pipeline.id, None).await;
            }
            Err(e) => {
                tracing::warn!(pipeline = %pipeline.id, error = %e, "pipelines: roll failed");
                let _ = db.record_roll(&pipeline.id, Some(&e.to_string())).await;
            }
        }
    }
    written
}

/// The time (ms) a staged object's name starts with.
fn staged_at(key: &str) -> Option<i64> {
    key.rsplit('/').next()?.split('-').next()?.parse().ok()
}

/// What one pipeline rolls with.
struct Plan {
    stream: Object,
    sink: Object,
    bucket: String,
}

async fn plan(state: &AppState, pipeline: &Pipeline) -> Result<Plan, Unavailable> {
    let db = super::db(state)?;
    let get = |kind, id: String| {
        let db = db.clone();
        async move {
            db.get(kind, Some(pipeline.tenant), &id)
                .await
                .map_err(|e| Unavailable::Failed(e.to_string()))?
                .ok_or_else(|| Unavailable::Failed("the pipeline's stream or sink is gone".into()))
        }
    };
    let stream = get(Kind::Stream, pipeline.stream_id.clone()).await?;
    let sink = get(Kind::Sink, pipeline.sink_id.clone()).await?;
    let bucket = sink_bucket(&sink.definition)
        .ok_or_else(|| Unavailable::Failed("the sink names no bucket".into()))?
        .to_owned();
    Ok(Plan {
        stream,
        sink,
        bucket,
    })
}

/// The bucket a sink writes into.
#[must_use]
pub fn sink_bucket(definition: &Value) -> Option<&str> {
    definition.pointer("/config/bucket").and_then(Value::as_str)
}

/// The fields of a stream's records.
#[must_use]
pub fn stream_fields(definition: &Value) -> Vec<Field> {
    let fields: Vec<Field> = definition
        .pointer("/schema/fields")
        .and_then(|f| serde_json::from_value(f.clone()).ok())
        .unwrap_or_default();
    if fields.is_empty() {
        schema::unstructured()
    } else {
        fields
    }
}

/// The fields of a sink's schema, if it has one.
#[must_use]
pub fn sink_fields(definition: &Value) -> Option<Vec<Field>> {
    definition
        .pointer("/schema/fields")
        .and_then(|f| serde_json::from_value::<Vec<Field>>(f.clone()).ok())
        .filter(|f| !f.is_empty())
}

async fn roll(
    state: &AppState,
    client: &BucketClient,
    pipeline: &Pipeline,
    now: i64,
) -> Result<usize, Unavailable> {
    let plan = plan(state, pipeline).await?;
    let prefix = super::incoming_prefix(&pipeline.id);
    let listing = client.list(&plan.bucket, &prefix, None, 1000, true).await?;
    let staged = listing.objects;
    let Some(first) = staged.first() else {
        return Ok(0);
    };
    let config = plan.sink.definition.get("config");
    let policy = |k: &str| {
        config
            .and_then(|c| c.get("rolling_policy"))
            .and_then(|p| p.get(k))
            .and_then(Value::as_u64)
    };
    let interval = policy("interval_seconds")
        .unwrap_or(DEFAULT_INTERVAL)
        .max(1);
    let size = policy("file_size_bytes").filter(|s| *s > 0);
    let oldest = staged_at(&first.key).unwrap_or(0);
    let total: u64 = staged.iter().map(|o| o.size).sum();
    let due = now.saturating_sub(oldest) >= i64::try_from(interval * 1000).unwrap_or(i64::MAX)
        || size.is_some_and(|s| total >= s);
    if !due {
        return Ok(0);
    }
    let mut take: Vec<&BucketObjectEntry> = Vec::new();
    let mut bytes = 0;
    for object in &staged {
        if !take.is_empty()
            && (take.len() >= super::MAX_ROLL_OBJECTS
                || bytes + object.size > super::MAX_ROLL_BYTES)
        {
            break;
        }
        bytes += object.size;
        take.push(object);
    }
    let mut records: Vec<Map<String, Value>> = Vec::new();
    for object in &take {
        let Some(body) = super::read_object(client, &plan.bucket, &object.key).await? else {
            continue;
        };
        for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            if let Ok(Value::Object(record)) = serde_json::from_slice(line) {
                records.push(record);
            }
        }
    }
    let first_name = first
        .key
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim_end_matches(".ndjson")
        .to_owned();
    write_batch(
        state,
        client,
        &plan,
        &pipeline.sql,
        records,
        &first_name,
        oldest,
    )
    .await?;
    for object in &take {
        client.delete(&plan.bucket, &object.key).await?;
    }
    Ok(1)
}

async fn write_batch(
    state: &AppState,
    client: &BucketClient,
    plan: &Plan,
    sql: &str,
    records: Vec<Map<String, Value>>,
    first_name: &str,
    at: i64,
) -> Result<(), Unavailable> {
    let statement = batch::parse(sql).map_err(Unavailable::Failed)?;
    let fields = stream_fields(&plan.stream.definition);
    let sink = sink_fields(&plan.sink.definition);
    let stream_name = plan.stream.name.clone();
    let output = tokio::task::spawn_blocking(move || {
        batch::run(
            &stream_name,
            &fields,
            &records,
            &statement.select,
            sink.as_deref(),
        )
    })
    .await
    .map_err(|e| Unavailable::Failed(e.to_string()))?
    .map_err(Unavailable::Failed)?;
    if output.dropped > 0 {
        tracing::info!(
            dropped = output.dropped,
            "pipelines: rows the sink's schema refused"
        );
    }
    if is_catalog_sink(&plan.sink.definition) {
        return append_to_table(state, plan, &output, first_name).await;
    }
    let format = files::Format::of(plan.sink.definition.get("format"));
    let key = file_key(
        plan.sink.definition.get("config"),
        first_name,
        at,
        format.extension(),
    );
    let content_type = format.content_type();
    let body = tokio::task::spawn_blocking(move || {
        files::write(&format, &output.fields, &output.rows, None)
    })
    .await
    .map_err(|e| Unavailable::Failed(e.to_string()))?
    .map_err(Unavailable::Failed)?;
    client
        .put(&plan.bucket, &key, Some(content_type), Bytes::from(body))
        .await?;
    Ok(())
}

/// Whether a sink appends to a table of the bucket's catalog (ADR-0159 §5).
#[must_use]
pub fn is_catalog_sink(definition: &Value) -> bool {
    matches!(
        definition.get("type").and_then(Value::as_str),
        Some("r2_data_catalog" | "basin_catalog")
    )
}

/// The namespace (levels joined with U+001F) and table of a catalog sink.
#[must_use]
pub fn catalog_table(definition: &Value) -> (String, String) {
    let get = |p: &str| definition.pointer(p).and_then(Value::as_str);
    let namespace = get("/config/namespace").unwrap_or("default");
    (
        namespace.replace('.', &catalog::SEPARATOR.to_string()),
        get("/config/table_name").unwrap_or_default().to_owned(),
    )
}

/// Appends a batch's output to the sink's table, creating the namespace and the table from the
/// output columns first when they do not exist.
async fn append_to_table(
    state: &AppState,
    plan: &Plan,
    output: &batch::Output,
    first_name: &str,
) -> Result<(), Unavailable> {
    let failed = |e: catalog::CatalogError| Unavailable::Failed(format!("the catalog: {e}"));
    let ctx = catalog::Ctx::open(state, plan.sink.tenant, &plan.bucket)
        .await
        .map_err(failed)?;
    let (namespace, table) = catalog_table(&plan.sink.definition);
    if ctx.namespace(&namespace).await.map_err(failed)?.is_none() {
        match ctx
            .db
            .create_namespace(&ctx.catalog.id, &namespace, &serde_json::json!({}))
            .await
        {
            Err(crate::store::StoreError::Conflict) | Ok(()) => {}
            Err(e) => return Err(Unavailable::Failed(e.to_string())),
        }
    }
    if ctx
        .db
        .table(&ctx.catalog.id, &namespace, &table)
        .await
        .map_err(|e| Unavailable::Failed(e.to_string()))?
        .is_none()
    {
        let schema = iceberg::schema_of(&iceberg::stored_fields(&output.fields));
        let request = serde_json::json!({ "name": table, "schema": schema });
        match ctx.create(&namespace, &table, &request).await {
            Ok(_) | Err(catalog::CatalogError::Conflict(..)) => {}
            Err(e) => return Err(failed(e)),
        }
    }
    let compression = files::Format::catalog_compression(plan.sink.definition.get("format"));
    ctx.append(
        &namespace,
        &table,
        first_name,
        (&output.fields, &output.rows),
        &compression,
    )
    .await
    .map_err(failed)
}

/// `<path>/<partition>/<prefix><name><suffix>.<ext>` of an `r2` sink.
#[must_use]
pub fn file_key(config: Option<&Value>, name: &str, at_ms: i64, ext: &str) -> String {
    let get = |p: &str| config.and_then(|c| c.pointer(p)).and_then(Value::as_str);
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let pattern = get("/partitioning/time_pattern").unwrap_or(DEFAULT_PATTERN);
    let partition = pattern
        .replace("%Y", &format!("{:04}", at.year()))
        .replace("%m", &format!("{:02}", u8::from(at.month())))
        .replace("%d", &format!("{:02}", at.day()))
        .replace("%H", &format!("{:02}", at.hour()))
        .replace("%M", &format!("{:02}", at.minute()))
        .replace("%S", &format!("{:02}", at.second()));
    let mut parts: Vec<String> = Vec::new();
    for part in [get("/path").unwrap_or(""), partition.as_str()] {
        let part = part.trim_matches('/');
        if !part.is_empty() {
            parts.push(part.to_owned());
        }
    }
    parts.push(format!(
        "{}{name}{}.{ext}",
        get("/file_naming/prefix").unwrap_or(""),
        get("/file_naming/suffix").unwrap_or("")
    ));
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn file_keys_follow_the_sink() {
        let at = 1_796_637_600_000; // 2026-12-07T10:00:00Z
        assert_eq!(
            file_key(None, "1-a", at, "parquet"),
            "year=2026/month=12/day=07/1-a.parquet"
        );
        let config = json!({
            "path": "/logs/", "partitioning": { "time_pattern": "dt=%Y-%m-%d/hr=%H" },
            "file_naming": { "prefix": "p-", "suffix": "-s" }
        });
        assert_eq!(
            file_key(Some(&config), "1-a", at, "json.gz"),
            "logs/dt=2026-12-07/hr=10/p-1-a-s.json.gz"
        );
        assert_eq!(
            staged_at("__pipelines/x/incoming/0001796637600000-abc.ndjson"),
            Some(at)
        );
    }
}
