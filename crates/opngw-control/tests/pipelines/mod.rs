//! Pipelines as tables (ADR-0159 §1–§4): streams, sinks and pipelines in Cloudflare's
//! `pipelines/v1` shape, the HTTP ingest endpoint and the roller's Parquet and JSON files, against
//! a storage node.

mod catalog;

use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use super::*;

/// Sends records to a stream's ingest endpoint on the tenant surface.
async fn ingest(
    h: &Harness,
    stream: &str,
    token: Option<&str>,
    origin: Option<&str>,
    body: &Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/pipelines/streams/{stream}/ingest"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(o) = origin {
        request = request.header(header::ORIGIN, o);
    }
    let response = h
        .tenant_app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The objects of a bucket below a prefix (all levels).
async fn objects(h: &Harness, bucket: &str, prefix: &str) -> Vec<String> {
    let client = opngw_control::pipelines::bucket_client(&h.state, h.tenant)
        .await
        .unwrap();
    client
        .list(bucket, prefix, None, 1000, true)
        .await
        .unwrap()
        .objects
        .into_iter()
        .map(|o| o.key)
        .collect()
}

async fn read(h: &Harness, bucket: &str, key: &str) -> Vec<u8> {
    let client = opngw_control::pipelines::bucket_client(&h.state, h.tenant)
        .await
        .unwrap();
    opngw_control::pipelines::read_object(&client, bucket, key)
        .await
        .unwrap()
        .unwrap()
        .to_vec()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn streams_sinks_and_pipelines_roll_records_into_files() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/storage/buckets", h.tenant),
        Some(&h.admin),
        Some(json!({ "name": "lake" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}/pipelines/v1", h.tenant);

    // A stream with a schema; names are SQL identifiers.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/streams"),
        Some(&h.admin),
        Some(json!({ "name": "bad-name" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, stream) = call(
        &h.app,
        "POST",
        &format!("{base}/streams"),
        Some(&h.admin),
        Some(json!({
            "name": "events",
            "schema": { "fields": [
                { "name": "id", "type": "int64", "required": true },
                { "name": "user", "type": "string" },
                { "name": "at", "type": "timestamp", "unit": "millisecond" }
            ] },
            "http": { "enabled": true, "authentication": false,
                      "cors": { "origins": ["https://app.example"] } }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{stream}");
    assert_eq!(stream["success"], json!(true));
    let stream_id = stream["result"]["id"].as_str().unwrap().to_owned();
    assert_eq!(stream_id.len(), 32);
    assert!(
        stream["result"]["endpoint"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/api/v1/pipelines/streams/{stream_id}/ingest"))
    );

    // Sinks: the bucket must be the tenant's; credentials are never kept.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/sinks"),
        Some(&h.admin),
        Some(json!({ "name": "nowhere", "type": "r2", "config": { "bucket": "missing" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, sink) = call(
        &h.app,
        "POST",
        &format!("{base}/sinks"),
        Some(&h.admin),
        Some(json!({
            "name": "lake_sink", "type": "r2",
            "format": { "type": "parquet", "compression": "zstd" },
            "config": { "bucket": "lake", "path": "events", "rolling_policy": { "interval_seconds": 1 },
                        "credentials": { "access_key_id": "a", "secret_access_key": "b" } }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sink}");
    assert!(sink["result"]["config"].get("credentials").is_none());
    // The sink reports the codec its files are written with, and why it differs.
    assert_eq!(
        sink["result"]["format"],
        json!({ "type": "parquet", "compression": "snappy" })
    );
    assert_eq!(
        sink["result"]["warnings"],
        json!(["zstd not supported, written as snappy"])
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/sinks"),
        Some(&h.admin),
        Some(json!({
            "name": "raw_sink", "type": "r2",
            "format": { "type": "json", "compression": "gzip" },
            "config": { "bucket": "lake", "path": "raw",
                        "partitioning": { "time_pattern": "dt=%Y-%m-%d" } }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // SQL is checked against the stream's columns.
    let (status, bad) = call(
        &h.app,
        "POST",
        &format!("{base}/validate_sql"),
        Some(&h.admin),
        Some(json!({ "sql": "INSERT INTO lake_sink SELECT nope FROM events" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        bad["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("nope"),
        "{bad}"
    );
    let (status, valid) = call(
        &h.app,
        "POST",
        &format!("{base}/validate_sql"),
        Some(&h.admin),
        Some(json!({ "sql": "INSERT INTO lake_sink SELECT * FROM events" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(valid["result"]["tables"]["events"]["type"], json!("stream"));
    let (status, pipeline) = call(
        &h.app,
        "POST",
        &format!("{base}/pipelines"),
        Some(&h.admin),
        Some(json!({ "name": "to_lake",
                     "sql": "INSERT INTO lake_sink SELECT id, user, at FROM events WHERE id > 1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pipeline}");
    assert_eq!(pipeline["result"]["status"], json!("running"));
    assert_eq!(pipeline["result"]["tables"].as_array().unwrap().len(), 2);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/pipelines"),
        Some(&h.admin),
        Some(json!({ "name": "raw", "sql": "INSERT INTO raw_sink SELECT * FROM events" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Ingest: invalid records are accepted and dropped; the storage node learns the key soon.
    let records = json!([
        { "id": 1, "user": "zoe" },
        { "id": 2, "user": "ann", "at": "2026-12-07T10:00:00Z" },
        { "id": "three" },
        { "id": 3, "extra": true }
    ]);
    let (headers, answer) = eventually(|| async {
        let (status, headers, answer) =
            ingest(&h, &stream_id, None, Some("https://app.example"), &records).await;
        if status == StatusCode::OK {
            Ok((headers, answer))
        } else {
            Err(format!("{status}: {answer}"))
        }
    })
    .await;
    assert_eq!(answer["result"]["committed"], json!(3));
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );
    let (status, _, _) = ingest(&h, &stream_id, None, None, &json!({ "id": 1 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(objects(&h, "lake", "__pipelines/").await.len(), 2);

    // Streams and sinks in use stay.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/streams/{stream_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The roller writes one file per pipeline and removes the staged records.
    let later = i64::try_from(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(10)).unix_timestamp_nanos()
            / 1_000_000,
    )
    .unwrap();
    assert_eq!(
        opngw_control::pipelines::roller::run_once(&h.state, later).await,
        2
    );
    assert_eq!(
        objects(&h, "lake", "__pipelines/").await,
        Vec::<String>::new()
    );
    let parquet: Vec<String> = objects(&h, "lake", "events/").await;
    assert_eq!(parquet.len(), 1, "{parquet:?}");
    assert!(parquet[0].starts_with("events/year="), "{}", parquet[0]);
    assert!(parquet[0].ends_with(".parquet"));
    let bytes = bytes::Bytes::from(read(&h, "lake", &parquet[0]).await);
    let batches: Vec<arrow_array::RecordBatch> = ParquetRecordBatchReaderBuilder::try_new(bytes)
        .unwrap()
        .build()
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let batch = &batches[0];
    assert_eq!(batch.num_rows(), 2);
    let ids = batch
        .column(0)
        .as_any()
        .downcast_ref::<arrow_array::Int64Array>()
        .unwrap();
    assert_eq!(ids.values(), &[2, 3]);
    assert_eq!(
        batch.schema().field(2).data_type(),
        &arrow_schema::DataType::Timestamp(
            arrow_schema::TimeUnit::Millisecond,
            Some("+00:00".into())
        )
    );
    let raw: Vec<String> = objects(&h, "lake", "raw/").await;
    assert_eq!(raw.len(), 1);
    assert!(
        raw[0].starts_with("raw/dt=") && raw[0].ends_with(".json.gz"),
        "{}",
        raw[0]
    );
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(read(&h, "lake", &raw[0]).await.as_slice()),
        &mut text,
    )
    .unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.contains(r#""at":"2026-12-07T10:00:00Z""#), "{text}");
    // Nothing staged: nothing to roll.
    assert_eq!(
        opngw_control::pipelines::roller::run_once(&h.state, later).await,
        0
    );

    // Authentication: a token with pipelines:send, nothing without.
    let (status, _) = call(
        &h.app,
        "PATCH",
        &format!("{base}/streams/{stream_id}"),
        Some(&h.admin),
        Some(json!({ "http": { "enabled": true, "authentication": true } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = ingest(&h, &stream_id, None, None, &json!([{ "id": 9 }])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let admin = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let session = tenant_session(&h.store, admin).await;
    let mut tokens = Vec::new();
    for scopes in [json!(["pipelines:send"]), json!(["config:read"])] {
        let (status, body) = call(
            &h.tenant_app,
            "POST",
            "/api/v1/me/tokens",
            Some(&session),
            Some(
                json!({ "name": "send", "tenant_id": h.tenant, "scopes": scopes,
                         "expires_in_days": 1 }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        tokens.push(body["secret"].as_str().unwrap().to_owned());
    }
    let (status, _, answer) = ingest(
        &h,
        &stream_id,
        Some(&tokens[0]),
        None,
        &json!([{ "id": 9 }]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _, _) = ingest(
        &h,
        &stream_id,
        Some(&tokens[1]),
        None,
        &json!([{ "id": 9 }]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Cloudflare's paths and envelope.
    let (status, list) = call(
        &h.app,
        "GET",
        &format!(
            "/client/v4/accounts/{}/pipelines/v1/pipelines?per_page=1",
            h.tenant
        ),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["result"].as_array().unwrap().len(), 1);
    assert_eq!(list["result_info"]["total_count"], json!(2));
    let (status, sinks) = call(
        &h.app,
        "GET",
        &format!("{base}/sinks?name=raw_sink"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sinks["result"][0]["format"]["compression"], json!("gzip"));

    // Pipelines go first, then their stream and sinks.
    for name in ["to_lake", "raw"] {
        let (status, _) = call(
            &h.app,
            "DELETE",
            &format!("{base}/pipelines/{name}"),
            Some(&h.admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    for path in [
        format!("{base}/streams/{stream_id}"),
        format!("{base}/sinks/lake_sink"),
        format!("{base}/sinks/raw_sink"),
    ] {
        let (status, body) = call(&h.app, "DELETE", &path, Some(&h.admin), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, _, _) = ingest(&h, &stream_id, Some(&tokens[0]), None, &json!([])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
