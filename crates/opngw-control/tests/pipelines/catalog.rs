//! The Iceberg REST catalog of a bucket and `r2_data_catalog` sinks (ADR-0159 §5).

use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use super::*;

fn now_plus_minutes(m: i64) -> i64 {
    i64::try_from(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(m)).unix_timestamp_nanos()
            / 1_000_000,
    )
    .unwrap()
}

/// Without a published S3 endpoint (no `--public-storage`) the catalog never hands out the
/// internal one (`http://storage:9000` on a single host, which clients outside cannot resolve):
/// the requests that answer with S3 settings fail with a 422 naming `--public-storage` before
/// they change anything; the catalog itself (namespaces, listings) keeps working.
#[tokio::test]
async fn catalogs_without_a_public_storage_endpoint_vend_no_internal_one() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let t = h.tenant;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/storage/buckets"),
        Some(&h.admin),
        Some(json!({ "name": "lake" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, enabled) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/r2-catalog/lake/enable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    let rest = format!("/api/v1/tenants/{t}/iceberg/lake/v1");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces"),
        Some(&h.admin),
        Some(json!({ "namespace": ["web"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let schema = json!({ "type": "struct", "schema-id": 0, "fields": [
        { "id": 1, "name": "id", "required": true, "type": "long" }
    ] });
    let (status, refused) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces/web/tables"),
        Some(&h.admin),
        Some(json!({ "name": "clicks", "schema": schema })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.contains("--public-storage"), "{message}");
    assert!(!refused.to_string().contains("s3.endpoint"), "{refused}");
    // Nothing was created.
    let (status, tables) = call(
        &h.app,
        "GET",
        &format!("{rest}/namespaces/web/tables"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tables["identifiers"], json!([]), "{tables}");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{rest}/namespaces/web/tables/clicks"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn catalogs_keep_tables_and_sinks_append_to_them() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    // The object storage is published (`--public-storage`): its endpoint is the one Iceberg
    // clients get.
    let h = harness_storage(endpoint.clone()).await;
    storage_node(h.store.clone(), listener).await;
    for bucket in ["lake", "plain"] {
        let (status, _) = call(
            &h.app,
            "POST",
            &format!("/api/v1/tenants/{}/storage/buckets", h.tenant),
            Some(&h.admin),
            Some(json!({ "name": bucket })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    // The storage node picks up the tenant's console key with its first bucket.
    let client = opngw_control::pipelines::bucket_client(&h.state, h.tenant)
        .await
        .unwrap();
    for _ in 0..100 {
        if client.list("lake", "", None, 1, true).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let t = h.tenant;
    let manage = format!("/api/v1/tenants/{t}/r2-catalog");

    // Enabling: Cloudflare's paths, idempotent, a warehouse named <account>_<bucket>.
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{manage}/lake"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{manage}/missing/enable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, enabled) = call(
        &h.app,
        "POST",
        &format!("{manage}/lake/enable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    let warehouse = format!("{}_lake", t.simple());
    assert_eq!(enabled["result"]["name"], json!(warehouse));
    assert!(
        enabled["result"]["catalog_uri"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/api/v1/tenants/{t}/iceberg/lake"))
    );
    let (_, again) = call(
        &h.app,
        "POST",
        &format!("{manage}/lake/enable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(again["result"]["id"], enabled["result"]["id"]);
    let (status, listed) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{t}/basin-catalog"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["result"]["warehouses"].as_array().unwrap().len(), 1);

    // The REST catalog: config, namespaces, tables, commits.
    let rest = format!("/api/v1/tenants/{t}/iceberg/lake/v1");
    let (status, config) = call(
        &h.app,
        "GET",
        &format!("{rest}/config"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{config}");
    assert_eq!(config["overrides"]["warehouse"], json!(warehouse));
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces"),
        Some(&h.admin),
        Some(json!({ "namespace": ["manual"], "properties": { "owner": "ops" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces"),
        Some(&h.admin),
        Some(json!({ "namespace": ["manual"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let schema = json!({ "type": "struct", "schema-id": 0, "fields": [
        { "id": 1, "name": "id", "required": true, "type": "long" },
        { "id": 2, "name": "note", "required": false, "type": "string" }
    ] });
    let (status, created) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces/manual/tables"),
        Some(&h.admin),
        Some(json!({ "name": "notes", "schema": schema })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let location = created["metadata-location"].as_str().unwrap().to_owned();
    assert!(
        location.starts_with("s3://lake/__r2_data_catalog/"),
        "{location}"
    );
    assert!(created["config"]["s3.access-key-id"].as_str().is_some());
    assert_eq!(created["config"]["s3.endpoint"], json!(endpoint));
    assert_eq!(created["config"]["s3.region"], json!("auto"));
    let uuid = created["metadata"]["table-uuid"].clone();
    // A commit whose requirement no longer holds is refused; a fitting one swaps the metadata.
    let (status, failed) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces/manual/tables/notes"),
        Some(&h.admin),
        Some(json!({ "requirements": [{ "type": "assert-table-uuid", "uuid": "00000000-0000-0000-0000-000000000000" }],
                     "updates": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(failed["error"]["type"], json!("CommitFailedException"));
    let (status, committed) = call(
        &h.app,
        "POST",
        &format!("{rest}/namespaces/manual/tables/notes"),
        Some(&h.admin),
        Some(
            json!({ "requirements": [{ "type": "assert-table-uuid", "uuid": uuid }],
                     "updates": [{ "action": "set-properties", "updates": { "k": "v" } }] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert_eq!(committed["metadata"]["properties"]["k"], json!("v"));
    assert_eq!(
        committed["metadata"]["metadata-log"][0]["metadata-file"],
        json!(location)
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{rest}/tables/rename"),
        Some(&h.admin),
        Some(
            json!({ "source": { "namespace": ["manual"], "name": "notes" },
                     "destination": { "namespace": ["manual"], "name": "memos" } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, tables) = call(
        &h.app,
        "GET",
        &format!("{rest}/namespaces/manual/tables"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(
        tables["identifiers"],
        json!([{ "namespace": ["manual"], "name": "memos" }])
    );
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{rest}/namespaces/manual"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{rest}/namespaces/manual/tables/memos?purgeRequested=true"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, missing) = call(
        &h.app,
        "GET",
        &format!("{rest}/namespaces/manual/tables/memos"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing["error"]["type"], json!("NoSuchTableException"));

    // An r2_data_catalog sink needs an enabled catalog and a table name.
    let base = format!("/api/v1/tenants/{t}/pipelines/v1");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/streams"),
        Some(&h.admin),
        Some(json!({ "name": "clicks", "schema": { "fields": [
            { "name": "id", "type": "int64", "required": true },
            { "name": "at", "type": "timestamp", "unit": "millisecond" },
            { "name": "n", "type": "uint32" }
        ] }, "http": { "enabled": true, "authentication": false } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/sinks"),
        Some(&h.admin),
        Some(json!({ "name": "plain_table", "type": "r2_data_catalog",
                     "config": { "bucket": "plain", "table_name": "clicks" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, sink) = call(
        &h.app,
        "POST",
        &format!("{base}/sinks"),
        Some(&h.admin),
        Some(json!({ "name": "clicks_table", "type": "r2_data_catalog",
                     "config": { "bucket": "lake", "namespace": "web", "table_name": "clicks",
                                 "rolling_policy": { "interval_seconds": 1 } } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sink}");
    let (status, pipeline) = call(
        &h.app,
        "POST",
        &format!("{base}/pipelines"),
        Some(&h.admin),
        Some(json!({ "name": "clicks_to_table", "sql": "INSERT INTO clicks_table SELECT * FROM clicks" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pipeline}");
    let stream_id = call(
        &h.app,
        "GET",
        &format!("{base}/streams/clicks"),
        Some(&h.admin),
        None,
    )
    .await
    .1["result"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Two rolls: the first creates namespace and table, each appends a snapshot.
    for (round, records) in [
        json!([{ "id": 1, "at": 1_796_637_600_000_i64, "n": 7 }, { "id": 2 }]),
        json!([{ "id": 3 }]),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, _) = ingest(&h, &stream_id, None, None, &records).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            opngw_control::pipelines::roller::run_once(
                &h.state,
                now_plus_minutes(10 * (i64::try_from(round).unwrap() + 1))
            )
            .await,
            1
        );
    }
    let ns = "web";
    let (status, loaded) = call(
        &h.app,
        "GET",
        &format!("{rest}/namespaces/web/tables/clicks"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{loaded}");
    let metadata = &loaded["metadata"];
    assert_eq!(metadata["snapshots"].as_array().unwrap().len(), 2);
    let current = opngw_control::pipelines::iceberg::snapshot(metadata).unwrap();
    assert_eq!(current["summary"]["total-records"], json!("3"));
    assert_eq!(
        opngw_control::pipelines::iceberg::current_schema(metadata).unwrap()["fields"][1]["type"],
        json!("timestamptz")
    );
    let ctx = opngw_control::pipelines::catalog::Ctx::open(&h.state, t, "lake")
        .await
        .unwrap();
    let files = ctx.data_files(metadata).await.unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files.iter().map(|f| f.records).sum::<i64>(), 3);
    let first = files.iter().find(|f| f.records == 2).unwrap();
    let bytes = ctx.read(&first.path).await.unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(bytes).unwrap();
    // The sink names no format: data files are zstd Parquet (Cloudflare's default), which R2 SQL
    // reads below.
    assert!(matches!(
        reader.metadata().row_group(0).column(0).compression(),
        parquet::basic::Compression::ZSTD(_)
    ));
    let schema = reader.schema().clone();
    assert_eq!(schema.field(0).metadata()["PARQUET:field_id"], "1");
    assert_eq!(
        schema.field(1).data_type(),
        &arrow_schema::DataType::Timestamp(
            arrow_schema::TimeUnit::Microsecond,
            Some("+00:00".into())
        )
    );
    let batch = reader.build().unwrap().next().unwrap().unwrap();
    let at = batch
        .column(1)
        .as_any()
        .downcast_ref::<arrow_array::TimestampMicrosecondArray>()
        .unwrap();
    assert_eq!(at.value(0), 1_796_637_600_000_000);
    assert!(ctx.namespace(ns).await.unwrap().is_some());

    // R2 SQL over the table: SHOW, DESCRIBE, SELECT with joins; at most the default limit.
    let sql = |query: &str| json!({ "warehouse": warehouse, "query": query });
    let r2_sql = format!("/api/v1/tenants/{t}/r2-sql/query/lake");
    let (status, shown) = call(
        &h.app,
        "POST",
        &r2_sql,
        Some(&h.admin),
        Some(sql("SHOW DATABASES")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(
        shown["result"]["rows"],
        json!([{ "namespace": "manual" }, { "namespace": "web" }])
    );
    let (_, tables) = call(
        &h.app,
        "POST",
        &r2_sql,
        Some(&h.admin),
        Some(sql("SHOW TABLES IN web")),
    )
    .await;
    assert_eq!(
        tables["result"]["rows"],
        json!([{ "namespace": "web", "table_name": "clicks" }])
    );
    let (_, described) = call(
        &h.app,
        "POST",
        &r2_sql,
        Some(&h.admin),
        Some(sql("DESCRIBE web.clicks")),
    )
    .await;
    assert_eq!(
        described["result"]["rows"][0],
        json!({ "column_name": "id", "data_type": "Int64", "is_nullable": "YES" })
    );
    let (status, selected) = call(
        &h.app,
        "POST",
        &format!("/api/v1/accounts/{t}/r2-sql/query/lake"),
        Some(&h.admin),
        Some(sql("SELECT c.id, c.at, d.n FROM web.clicks c JOIN web.clicks d ON d.id = c.id ORDER BY c.id")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{selected}");
    let result = &selected["result"];
    assert_eq!(result["rows"].as_array().unwrap().len(), 3);
    assert_eq!(
        result["rows"][0],
        json!({ "id": 1, "at": "2026-12-07T10:00:00Z", "n": 7 })
    );
    assert_eq!(
        result["schema"][0],
        json!({ "name": "id", "type": "Int64" })
    );
    assert_eq!(result["metrics"]["files_scanned"], json!(2));
    let (_, counted) = call(
        &h.app,
        "POST",
        &r2_sql,
        Some(&h.admin),
        Some(sql("SELECT count(*) AS n FROM web.clicks")),
    )
    .await;
    assert_eq!(counted["result"]["rows"], json!([{ "n": 3 }]));
    for bad in ["DELETE FROM web.clicks", "SELECT * FROM web.missing"] {
        let (status, _) = call(&h.app, "POST", &r2_sql, Some(&h.admin), Some(sql(bad))).await;
        assert!(status.is_client_error(), "{bad}: {status}");
    }
    let (status, _) = call(
        &h.app,
        "POST",
        &r2_sql,
        Some(&h.admin),
        Some(json!({ "warehouse": "other_lake", "query": "SHOW DATABASES" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Disabling forgets the catalog; the files stay.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{manage}/lake/disable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{rest}/config"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(
        objects(&h, "lake", "__r2_data_catalog/").await,
        Vec::<String>::new()
    );
}

/// A bucket that is an Iceberg warehouse cannot be deleted while its catalog is enabled: the
/// delete answers 409 `bucket_has_catalog` naming the disable call, changes nothing, and goes
/// through once the catalog is disabled.
#[tokio::test]
async fn buckets_with_a_catalog_are_not_deleted() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let t = h.tenant;
    let bucket = format!("/api/v1/tenants/{t}/storage/buckets/lake");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/storage/buckets"),
        Some(&h.admin),
        Some(json!({ "name": "lake" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, enabled) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/r2-catalog/lake/enable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");

    let (status, refused) = call(&h.app, "DELETE", &bucket, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "bucket_has_catalog", "{refused}");
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("/r2-catalog/lake/disable"), "{message}");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{t}/r2-catalog/lake"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the catalog stays");

    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/r2-catalog/lake/disable"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&h.app, "DELETE", &bucket, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}
