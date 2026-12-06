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
    // An expression is a string or null.
    let (status, _) = call(
        &h.app,
        "PATCH",
        &format!("{base}/policies/public/t/p"),
        Some(&h.admin),
        Some(json!({ "using": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // The structure, its changes and manual branches (ADR-0126 and ADR-0120 addenda) of an
    // unknown instance.
    for (method, path, body) in [
        ("GET", "schema?schema=public", None),
        (
            "POST",
            "indexes",
            Some(json!({ "table": "t", "columns": ["a"], "dry_run": true })),
        ),
        ("PATCH", "indexes/public/i", Some(json!({ "name": "j" }))),
        ("DELETE", "indexes/public/i?dry_run=true", None),
        (
            "POST",
            "foreign-keys",
            Some(json!({ "table": "t", "columns": ["a"],
            "references": { "table": "u" }, "dry_run": true })),
        ),
        (
            "PATCH",
            "foreign-keys/public/t/fk",
            Some(json!({ "columns": ["a"],
            "references": { "table": "u" } })),
        ),
        ("DELETE", "foreign-keys/public/t/fk", None),
        (
            "PUT",
            "tables/public/t/row-security",
            Some(json!({ "enabled": true })),
        ),
        (
            "POST",
            "policies",
            Some(json!({ "table": "t", "name": "p", "using": "true" })),
        ),
        (
            "PATCH",
            "policies/public/t/p",
            Some(json!({ "using": "true" })),
        ),
        // `null` removes an expression (ADR-0126 addendum); it reads the policy first.
        (
            "PATCH",
            "policies/public/t/p",
            Some(json!({ "using": null, "dry_run": true })),
        ),
        (
            "PATCH",
            "policies/public/t/p",
            Some(json!({ "with_check": null, "using": "true" })),
        ),
        ("DELETE", "policies/public/t/p", None),
    ] {
        let (status, answer) = call(
            &h.app,
            method,
            &format!("{base}/{path}"),
            Some(&h.admin),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
    }
    let branches = format!("/api/v1/tenants/{}/postgres/shop-db/branches", h.tenant);
    let (status, _) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Database regions (ADR-0125 addendum): none without database nodes.
    let (status, regions) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/databases/regions", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{regions}");
    assert_eq!(
        regions,
        json!({ "regions": [], "default_region": null, "nodes_without_region": 0 })
    );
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

/// A SQLite database node on a local listener and a harness that queries it.
async fn database_node() -> (Harness, Arc<opngw_database::Databases>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("opngw-schema-{}", Uuid::now_v7()));
    let databases = opngw_database::Databases::open(&dir, opngw_database::Limits::default())
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let node = Arc::clone(&databases);
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_database::router(node)).await;
    });
    (harness_bindings(address).await, databases, dir)
}

/// Serves these databases on the node with the editor's token.
async fn serve(h: &Harness, databases: &opngw_database::Databases, ids: &[Uuid]) {
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let mut specs = Vec::new();
    for id in ids {
        let token = opngw_control::storage::editor_token(h.store.as_ref(), &vault, *id)
            .await
            .unwrap();
        specs.push(opngw_database::DatabaseSpec {
            id: *id,
            tenant: h.tenant,
            token_hashes: vec![opngw_database::token_hash(&token)],
            max_bytes: 1 << 20,
            restore: None,
        });
    }
    databases.sync(specs).await;
}

async fn viewer(h: &Harness) -> String {
    let (id, session) = member(h, "viewer@example.com").await;
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{id}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert!(status.is_success(), "{body}");
    session
}

/// ADR-0126 addendum: the structure of a SQLite database (columns, indexes with partial
/// predicates, foreign keys) and generated index statements: a dry run only shows them (enough
/// for a viewer), applying needs `config:deploy`, runs them and is audited.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn sqlite_schema_is_described_and_indexes_change() {
    let (h, databases, dir) = database_node().await;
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
    serve(&h, &databases, &[id]).await;
    let base = format!("/api/v1/tenants/{}/databases/{id}/editor", h.tenant);
    for sql in [
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE)",
        "CREATE TABLE posts (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL \
         REFERENCES users (id) ON DELETE CASCADE, slug TEXT DEFAULT 'x', live INTEGER)",
        "CREATE INDEX posts_live ON posts (author_id, lower(slug)) WHERE live = 1",
        "CREATE VIEW live_posts AS SELECT * FROM posts WHERE live = 1",
    ] {
        let (status, body) = call(
            &h.app,
            "POST",
            &format!("{base}/query"),
            Some(&h.admin),
            Some(json!({ "sql": sql, "write": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sql}: {body}");
    }
    let schema = |query: &'static str| {
        let (app, admin, url) = (
            h.app.clone(),
            h.admin.clone(),
            format!("{base}/schema{query}"),
        );
        async move { call(&app, "GET", &url, Some(&admin), None).await }
    };
    let (status, described) = schema("").await;
    assert_eq!(status, StatusCode::OK, "{described}");
    assert_eq!(described["engine"], "sqlite");
    assert_eq!(described["roles"], Value::Null);
    let names: Vec<&str> = described["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["live_posts", "posts", "users"]);
    let posts = &described["tables"][1];
    assert_eq!(posts["kind"], "table");
    assert_eq!(posts["row_security"], Value::Null);
    assert_eq!(posts["columns"][1]["name"], "author_id");
    assert_eq!(posts["columns"][1]["nullable"], false);
    assert_eq!(posts["columns"][2]["default"], "'x'");
    let key = &posts["foreign_keys"][0];
    assert_eq!(key["columns"], json!(["author_id"]));
    assert_eq!(
        key["references"],
        json!({ "schema": "main", "table": "users", "columns": ["id"] })
    );
    assert_eq!(key["on_delete"], "cascade");
    assert_eq!(key["on_update"], "no_action");
    let index = &posts["indexes"][0];
    assert_eq!(index["name"], "posts_live");
    assert_eq!(index["columns"], json!(["author_id", null]));
    assert_eq!(index["predicate"], "live = 1");
    let users = &described["tables"][2];
    assert_eq!(users["indexes"][0]["unique"], true);
    let (_, one) = schema("?table=users").await;
    assert_eq!(one["tables"].as_array().unwrap().len(), 1);
    let (_, other) = schema("?schema=temp").await;
    assert_eq!(other["tables"], json!([]));

    // A dry run shows the statement; a viewer may ask for it, not apply it.
    let viewer = viewer(&h).await;
    let input = json!({ "table": "posts", "columns": ["slug"], "unique": true,
                        "where": "slug IS NOT NULL", "dry_run": true });
    let (status, dry) = call(
        &h.app,
        "POST",
        &format!("{base}/indexes"),
        Some(&viewer),
        Some(input.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dry}");
    assert_eq!(
        dry["sql"],
        r#"CREATE UNIQUE INDEX "posts_slug_key" ON "posts" ("slug") WHERE (slug IS NOT NULL);"#
    );
    assert_eq!(
        (dry["dry_run"].clone(), dry["applied"].clone()),
        (json!(true), json!(false))
    );
    let (_, unchanged) = schema("?table=posts").await;
    assert_eq!(
        unchanged["tables"][0]["indexes"].as_array().unwrap().len(),
        1
    );
    let mut apply = input.clone();
    apply["dry_run"] = json!(false);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/indexes"),
        Some(&viewer),
        Some(apply.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, applied) = call(
        &h.app,
        "POST",
        &format!("{base}/indexes"),
        Some(&h.admin),
        Some(apply),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["applied"], true);
    let (_, changed) = schema("?table=posts").await;
    let index = &changed["tables"][0]["indexes"][1];
    assert_eq!(index["name"], "posts_slug_key");
    assert_eq!(index["unique"], true);
    assert_eq!(index["predicate"], "(slug IS NOT NULL)");

    // Invalid input and SQL errors.
    for (input, code) in [
        (json!({ "table": "posts", "columns": [] }), "invalid"),
        (
            json!({ "table": "posts", "columns": ["a"], "method": "gin" }),
            "invalid",
        ),
        (
            json!({ "table": "posts", "columns": ["nope"] }),
            "sql_error",
        ),
    ] {
        let (status, error) = call(
            &h.app,
            "POST",
            &format!("{base}/indexes"),
            Some(&h.admin),
            Some(input.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{input}: {error}");
        assert_eq!(error["error"], code, "{error}");
    }

    // Dropped: a dry run first, then for real.
    let drop = format!("{base}/indexes/main/posts_slug_key");
    let (status, dry) = call(
        &h.app,
        "DELETE",
        &format!("{drop}?dry_run=true"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dry}");
    assert_eq!(dry["statements"], json!([r#"DROP INDEX "posts_slug_key""#]));
    let (status, _) = call(&h.app, "DELETE", &drop, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, dropped) = schema("?table=posts").await;
    assert_eq!(dropped["tables"][0]["indexes"].as_array().unwrap().len(), 1);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/indexes/temp/x?dry_run=true"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Applied changes are audited with their statements; dry runs are not.
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    assert!(text.contains("database.schema"), "{text}");
    assert!(text.contains("index.drop"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0120 addendum 2026-12-06: manual branches of an application's SQLite database, made and
/// removed without a preview: `schema` gets the base's tables and migration history but no rows,
/// `empty` nothing, `copy` is the database node's copy (`branch_of`).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn sqlite_databases_get_manual_branches() {
    use opngw_control::store::{BranchStore as _, DatabaseStore as _};

    let (h, databases, dir) = database_node().await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  production: {{}}\nresources:\n  db: {{ kind: sqlite }}\n\
         components:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{tenant}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    // Production's database, as a deployment links it.
    let base_id = Uuid::new_v4();
    let token = Token::generate();
    h.store
        .bind_app_database(
            (app_id, "production", "db"),
            Some(&opngw_control::store::HostedDatabase {
                id: base_id,
                tenant_id: h.tenant,
                name: "shop-production-db".into(),
                max_bytes: 1 << 20,
                created_at: clock::now(),
                restore: None,
                kind: "sqlite".into(),
                read_replication: "disabled".into(),
                primary_region: None,
                replica_regions: Vec::new(),
            }),
            &opngw_control::store::DatabaseToken {
                id: Uuid::new_v4(),
                database_id: base_id,
                name: "shop/production/db".into(),
                created_at: clock::now(),
            },
            &token.hash,
            AuditEntry::new(None, "test", "t"),
        )
        .await
        .unwrap();
    serve(&h, &databases, &[base_id]).await;
    // The database views name the application resource (manual branches exist only there); a
    // database made on its own has none. The list reads the links of its page at once.
    let (status, own) = call(
        &h.app,
        "POST",
        &format!("{tenant}/databases"),
        Some(&h.admin),
        Some(json!({ "name": "notes" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{own}");
    assert_eq!(own["application"], Value::Null);
    let linked = json!({ "id": app_id, "environment": "production", "resource": "db" });
    let (status, listed) = call(
        &h.app,
        "GET",
        &format!("{tenant}/databases"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let by_name = |name: &str| {
        listed["databases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(by_name("shop-production-db")["application"], linked);
    assert_eq!(by_name("notes")["application"], Value::Null);
    let (status, one) = call(
        &h.app,
        "GET",
        &format!("{tenant}/databases/{base_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["application"], linked);
    let (status, one) = call(
        &h.app,
        "GET",
        &format!("{tenant}/databases/{}", own["id"].as_str().unwrap()),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["application"], Value::Null);
    let query = |id: Uuid, sql: &str| {
        let (app, admin) = (h.app.clone(), h.admin.clone());
        let url = format!("/api/v1/tenants/{}/databases/{id}/editor/query", h.tenant);
        let body = json!({ "sql": sql, "write": true });
        async move { call(&app, "POST", &url, Some(&admin), Some(body)).await }
    };
    for sql in [
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO items (name) VALUES ('a'), ('b')",
        "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)",
        "INSERT INTO d1_migrations (name) VALUES ('0001_init.sql')",
    ] {
        let (status, body) = query(base_id, sql).await;
        assert_eq!(status, StatusCode::OK, "{sql}: {body}");
    }
    let branches = format!("{tenant}/databases/{base_id}/branches");
    let (status, empty) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["branches"], json!([]));

    // A viewer sees branches but makes none; names and modes are checked.
    let viewer = viewer(&h).await;
    let (status, _) = call(
        &h.app,
        "POST",
        &branches,
        Some(&viewer),
        Some(json!({ "name": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for input in [
        json!({ "name": "Feature" }),
        json!({ "name": "feature", "mode": "all" }),
    ] {
        let (status, error) = call(
            &h.app,
            "POST",
            &branches,
            Some(&h.admin),
            Some(input.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{input}: {error}");
    }

    // `schema`: the tables and the migration history, no rows.
    let (status, made) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["name"], "feature");
    assert_eq!(made["kind"], "sqlite");
    assert_eq!(made["mode"], "schema");
    assert_eq!(made["status"], "pending");
    assert_eq!(made["source_environment"], "production");
    assert_eq!(made["resource"], "db");
    let feature = Uuid::parse_str(made["database_id"].as_str().unwrap()).unwrap();
    let (status, _) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "feature", "mode": "empty" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    serve(&h, &databases, &[base_id, feature]).await;
    for _ in 0..3 {
        opngw_control::branches::manual::step(&h.state, clock::now()).await;
    }
    let (_, listed) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    let branch = &listed["branches"][0];
    assert_eq!(branch["status"], "ready", "{listed}");
    assert!(branch["branched_at"].is_string(), "{listed}");
    let (_, rows) = query(feature, "SELECT count(*) FROM items").await;
    assert_eq!(rows["rows"], json!([[0]]), "{rows}");
    let (_, history) = query(feature, "SELECT name FROM d1_migrations").await;
    assert_eq!(history["rows"], json!([["0001_init.sql"]]), "{history}");
    // Writes on the branch leave the base alone.
    let (status, _) = query(feature, "INSERT INTO items (name) VALUES ('new')").await;
    assert_eq!(status, StatusCode::OK);
    let (_, base_rows) = query(base_id, "SELECT count(*) FROM items").await;
    assert_eq!(base_rows["rows"], json!([[2]]));

    // `empty` is ready at once; `copy` is the database node's copy of the base.
    let (status, scratch) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "scratch", "mode": "empty" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scratch}");
    assert_eq!(scratch["status"], "ready");
    let (status, copy) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "copy", "mode": "copy" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{copy}");
    let copy_id = Uuid::parse_str(copy["database_id"].as_str().unwrap()).unwrap();
    let state = h.store.database_state().await.unwrap();
    assert_eq!(state.branches.get(&copy_id), Some(&base_id));
    let (_, listed) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    let names: Vec<&str> = listed["branches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["copy", "feature", "scratch"]);
    // A manual branch is not branched again; a standalone database has no branches.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{tenant}/databases/{feature}/branches"),
        Some(&h.admin),
        Some(json!({ "name": "deeper" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, standalone) = call(
        &h.app,
        "POST",
        &format!("{tenant}/databases"),
        Some(&h.admin),
        Some(json!({ "name": "loose" })),
    )
    .await;
    let (status, error) = call(
        &h.app,
        "POST",
        &format!(
            "{tenant}/databases/{}/branches",
            standalone["id"].as_str().unwrap()
        ),
        Some(&h.admin),
        Some(json!({ "name": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"], "not_supported");

    // Removal takes the branch's database with it; the base stays.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{branches}/feature"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{branches}/feature"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{tenant}/databases/{feature}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{branches}/feature"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let left: Vec<String> = h
        .store
        .app_branches(app_id)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.environment)
        .collect();
    assert_eq!(left, ["branch-copy", "branch-scratch"]);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{tenant}/databases/{base_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}
