//! The database editor (ADR-0083) against a real SQLite database node, and its PostgreSQL
//! routes up to the runner.

use super::*;

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn sqlite_databases_are_browsed_and_queried() {
    let dir = std::env::temp_dir().join(format!("opngw-editor-{}", Uuid::now_v7()));
    let databases = opngw_database::Databases::open(&dir, opngw_database::Limits::default())
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let node = Arc::clone(&databases);
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_database::router(node)).await;
    });
    let h = harness_bindings(address).await;
    let (status, created) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/databases", h.tenant),
        Some(&h.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    // The node accepts the control plane's own token for the database (as DatabaseService
    // hands it out).
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let token = opngw_control::storage::editor_token(h.store.as_ref(), &vault, id)
        .await
        .unwrap();
    databases
        .sync(vec![opngw_database::DatabaseSpec {
            id,
            tenant: h.tenant,
            token_hashes: vec![opngw_database::token_hash(&token)],
            max_bytes: 1 << 20,
            restore: None,
        }])
        .await;
    let base = format!("/api/v1/tenants/{}/databases/{id}/editor", h.tenant);
    let query = |sql: &str, write: bool| {
        let (app, admin, url) = (h.app.clone(), h.admin.clone(), format!("{base}/query"));
        let body = json!({ "sql": sql, "write": write });
        async move { call(&app, "POST", &url, Some(&admin), Some(body)).await }
    };

    // Read-only unless asked: a write is refused before it runs.
    let create = "CREATE TABLE items (id INTEGER PRIMARY KEY, big INTEGER, \
                  name TEXT NOT NULL DEFAULT 'x')";
    let (status, refused) = query(create, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "read_only");
    let (status, done) = query(create, true).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["command"], "CREATE");
    let (status, inserted) = query(
        "INSERT INTO items (big, name) VALUES (9007199254740993, 'a'), (2, 'b'), (3, 'c')",
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inserted}");
    assert_eq!(inserted["changes"], 3);
    let (_, view) = query(
        "CREATE VIEW cheap AS SELECT * FROM items WHERE big < 10",
        true,
    )
    .await;
    assert_eq!(view["command"], "CREATE");

    // Reads: big integers as strings, no precision lost.
    let (status, read) = query("-- all\nSELECT id, big, name FROM items ORDER BY id", false).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["command"], "SELECT");
    assert_eq!(read["row_count"], 3);
    assert_eq!(read["rows"][0], json!([1, "9007199254740993", "a"]));
    assert_eq!(read["columns"][1]["name"], "big");
    assert_eq!(read["truncated"], false);

    // SQL errors carry the database's message.
    let (status, error) = query("SELECT * FROM missing", false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "sql_error");
    assert!(
        error["message"].as_str().unwrap().contains("missing"),
        "{error}"
    );
    let (status, error) = query("SELECT 1; SELECT 2", false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let (status, _) = query("  ", false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Browsing: the schema `main`, tables and views, columns, pages of rows.
    let (_, schemas) = call(
        &h.app,
        "GET",
        &format!("{base}/schemas"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(schemas["schemas"], json!(["main"]));
    let (status, tables) = call(
        &h.app,
        "GET",
        &format!("{base}/tables"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tables}");
    assert_eq!(
        tables["tables"],
        json!([
            { "schema": "main", "name": "cheap", "kind": "view" },
            { "schema": "main", "name": "items", "kind": "table" },
        ])
    );
    let (status, table) = call(
        &h.app,
        "GET",
        &format!("{base}/tables/main/items"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{table}");
    assert_eq!(table["kind"], "table");
    assert_eq!(table["columns"][0]["name"], "id");
    assert_eq!(table["columns"][0]["primary_key"], true);
    assert_eq!(table["columns"][2]["nullable"], false);
    assert_eq!(table["columns"][2]["default"], "'x'");
    assert_eq!(table["columns"][2]["type"], "TEXT");
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("{base}/tables/main/items/rows?page=2&per_page=1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["rows"], json!([[2, 2, "b"]]));
    assert_eq!(page["columns"][1]["type"], "INTEGER");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/tables/main/items/rows?per_page=500"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/tables/main/nope"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Deletes need write as well; every query is audited.
    let (status, _) = query("DELETE FROM items", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, deleted) = query("DELETE FROM items", true).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["changes"], 3);
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    assert!(text.contains("database.query"), "{text}");
    assert!(text.contains("DELETE FROM items"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The PostgreSQL editor has the same routes as the SQLite one; an unknown instance is not
/// found on each of them, and a statement is checked before it reaches a runner.
#[tokio::test]
async fn postgres_editor_routes_match_sqlite() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/postgres/shop-db/editor", h.tenant);
    for path in [
        "schemas",
        "tables",
        "tables?schema=public",
        "tables/public/items",
        "tables/public/items/rows?page=2&per_page=10",
    ] {
        let (status, body) = call(
            &h.app,
            "GET",
            &format!("{base}/{path}"),
            Some(&h.admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/query"),
        Some(&h.admin),
        Some(json!({ "sql": "SELECT 1", "write": false, "role": "app" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/query"),
        Some(&h.admin),
        Some(json!({ "sql": "SELECT 1", "unknown": true })),
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    // Advisors, statement statistics and the query log (ADR-0126 addendum) of an unknown
    // instance.
    let instance = format!("/api/v1/tenants/{}/postgres/shop-db", h.tenant);
    for path in [
        "advisors",
        "query-stats?order=mean",
        "query-logs?min_mean_ms=200",
    ] {
        let (status, body) = call(
            &h.app,
            "GET",
            &format!("{instance}/{path}"),
            Some(&h.admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{instance}/query-stats?order=random"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sqlite_advisors_find_missing_and_duplicate_indexes() {
    let dir = std::env::temp_dir().join(format!("opngw-advisors-{}", Uuid::now_v7()));
    let databases = opngw_database::Databases::open(&dir, opngw_database::Limits::default())
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let node = Arc::clone(&databases);
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_database::router(node)).await;
    });
    let h = harness_bindings(address).await;
    let (status, created) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/databases", h.tenant),
        Some(&h.admin),
        Some(json!({ "name": "blog" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let token = opngw_control::storage::editor_token(h.store.as_ref(), &vault, id)
        .await
        .unwrap();
    databases
        .sync(vec![opngw_database::DatabaseSpec {
            id,
            tenant: h.tenant,
            token_hashes: vec![opngw_database::token_hash(&token)],
            max_bytes: 1 << 20,
            restore: None,
        }])
        .await;
    let base = format!("/api/v1/tenants/{}/databases/{id}", h.tenant);
    let advisors = |query: &str| {
        let (app, admin, url) = (
            h.app.clone(),
            h.admin.clone(),
            format!("{base}/advisors{query}"),
        );
        async move { call(&app, "GET", &url, Some(&admin), None).await }
    };
    // An empty database has nothing to say.
    let (status, report) = advisors("").await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["total"], 0);
    for sql in [
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)",
        "CREATE TABLE posts (id INTEGER PRIMARY KEY, author_id INTEGER REFERENCES users (id))",
        "CREATE TABLE comments (id INTEGER PRIMARY KEY, \
         author_id INTEGER REFERENCES users (id), created TEXT)",
        "CREATE INDEX comments_author ON comments (author_id, created)",
        "CREATE INDEX users_email ON users (email)",
        "CREATE INDEX users_email_again ON users (email)",
    ] {
        let (status, body) = call(
            &h.app,
            "POST",
            &format!("{base}/editor/query"),
            Some(&h.admin),
            Some(json!({ "sql": sql, "write": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sql}: {body}");
    }
    let (status, report) = advisors("").await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let found: Vec<(&str, &str, &str)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["name"].as_str().unwrap(),
                f["table"].as_str().unwrap(),
                f["level"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("duplicate_index", "users", "warn"),
            ("unindexed_foreign_keys", "posts", "info"),
        ]
    );
    assert_eq!(
        report["findings"][0]["object"],
        "users_email, users_email_again"
    );
    assert_eq!(report["findings"][1]["object"], "(author_id) → users");
    // Filters and pages.
    let (_, report) = advisors("?level=warn").await;
    assert_eq!(report["total"], 1);
    let (_, report) = advisors("?category=security").await;
    assert_eq!(report["total"], 0);
    let (_, report) = advisors("?limit=1&offset=1").await;
    assert_eq!(report["total"], 2);
    assert_eq!(report["findings"][0]["name"], "unindexed_foreign_keys");
    let (status, _) = advisors("?level=fatal").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    std::fs::remove_dir_all(&dir).ok();
}
