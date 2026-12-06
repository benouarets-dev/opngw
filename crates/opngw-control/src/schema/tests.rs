use serde_json::json;

use super::*;

fn index(table: &str, columns: &[&str]) -> IndexInput {
    IndexInput {
        schema: None,
        table: table.into(),
        name: None,
        columns: columns.iter().map(|c| (*c).to_owned()).collect(),
        unique: false,
        predicate: None,
        method: None,
        dry_run: false,
    }
}

fn reference(table: &str, columns: &[&str]) -> ForeignKeyReference {
    ForeignKeyReference {
        schema: None,
        table: table.into(),
        columns: columns.iter().map(|c| (*c).to_owned()).collect(),
    }
}

fn policy(name: &str, command: &str) -> PolicyInput {
    PolicyInput {
        schema: None,
        table: "posts".into(),
        name: name.into(),
        command: Some(command.into()),
        permissive: None,
        roles: Vec::new(),
        using: None,
        with_check: None,
        dry_run: false,
    }
}

#[test]
fn indexes_are_generated_and_quoted() {
    let mut input = index("users", &["email"]);
    input.unique = true;
    input.predicate = Some(" deleted_at IS NULL ".into());
    assert_eq!(
        create_index(Engine::Postgres, &input).unwrap(),
        [
            r#"CREATE UNIQUE INDEX "users_email_key" ON "public"."users" ("email") WHERE (deleted_at IS NULL)"#
        ]
    );
    let mut input = index("My \"Table\"", &["a", "b"]);
    input.schema = Some("app".into());
    input.method = Some("brin".into());
    assert_eq!(
        create_index(Engine::Postgres, &input).unwrap(),
        [r#"CREATE INDEX "My ""Table""_a_b_idx" ON "app"."My ""Table""" USING brin ("a", "b")"#]
    );
    // SQLite: one schema, no methods.
    assert_eq!(
        create_index(Engine::Sqlite, &index("t", &["x"])).unwrap(),
        [r#"CREATE INDEX "t_x_idx" ON "t" ("x")"#]
    );
    input.method = Some("rtree".into());
    assert!(create_index(Engine::Postgres, &input).is_err());
    assert!(create_index(Engine::Sqlite, &input).is_err());
    assert!(create_index(Engine::Postgres, &index("t", &[])).is_err());
    let mut other = index("t", &["x"]);
    other.schema = Some("temp".into());
    assert!(create_index(Engine::Sqlite, &other).is_err());
    // Generated names stay within 63 bytes.
    let long = "x".repeat(60);
    let made = create_index(Engine::Postgres, &index(&long, &["column"])).unwrap();
    let name = made[0].split('"').nth(1).unwrap();
    assert_eq!(name.len(), 63);
    assert!(name.ends_with("_idx"));
    assert!(ident(&"y".repeat(64)).is_err());
    assert!(ident("").is_err());
    assert_eq!(
        rename_index("public", "a", "b").unwrap(),
        [r#"ALTER INDEX "public"."a" RENAME TO "b""#]
    );
    assert_eq!(
        drop_index(Engine::Sqlite, "main", "a").unwrap(),
        [r#"DROP INDEX "a""#]
    );
}

#[test]
fn foreign_keys_are_generated() {
    let input = ForeignKeyInput {
        schema: None,
        table: "posts".into(),
        name: None,
        columns: vec!["author_id".into()],
        references: reference("users", &[]),
        on_delete: Some("cascade".into()),
        on_update: None,
        dry_run: false,
    };
    assert_eq!(
        add_foreign_key(&input).unwrap(),
        [
            r#"ALTER TABLE "public"."posts" ADD CONSTRAINT "posts_author_id_fkey" FOREIGN KEY ("author_id") REFERENCES "public"."users" ON DELETE CASCADE ON UPDATE NO ACTION"#
        ]
    );
    let change = ForeignKeyChange {
        name: Some("posts_author".into()),
        columns: vec!["author_id".into()],
        references: ForeignKeyReference {
            schema: Some("auth".into()),
            table: "users".into(),
            columns: vec!["id".into()],
        },
        on_delete: Some("set_null".into()),
        on_update: Some("restrict".into()),
        dry_run: false,
    };
    assert_eq!(
        alter_foreign_key(("public", "posts", "posts_author_id_fkey"), &change).unwrap(),
        [
            r#"ALTER TABLE "public"."posts" DROP CONSTRAINT "posts_author_id_fkey", ADD CONSTRAINT "posts_author" FOREIGN KEY ("author_id") REFERENCES "auth"."users" ("id") ON DELETE SET NULL ON UPDATE RESTRICT"#
        ]
    );
    let mut wrong = input.clone();
    wrong.on_delete = Some("explode".into());
    assert!(add_foreign_key(&wrong).is_err());
    let mut mismatch = input;
    mismatch.references = reference("users", &["id", "org"]);
    assert!(add_foreign_key(&mismatch).is_err());
    assert_eq!(
        drop_foreign_key("public", "posts", "fk").unwrap(),
        [r#"ALTER TABLE "public"."posts" DROP CONSTRAINT "fk""#]
    );
}

#[test]
fn row_security_and_policies_are_generated() {
    let on = RowSecurityInput {
        enabled: true,
        forced: Some(true),
        dry_run: false,
    };
    assert_eq!(
        row_security("public", "posts", &on).unwrap(),
        [
            r#"ALTER TABLE "public"."posts" ENABLE ROW LEVEL SECURITY"#,
            r#"ALTER TABLE "public"."posts" FORCE ROW LEVEL SECURITY"#,
        ]
    );
    let off = RowSecurityInput {
        enabled: false,
        forced: None,
        dry_run: false,
    };
    assert_eq!(row_security("public", "posts", &off).unwrap().len(), 1);

    let mut read = policy("read own", "select");
    read.roles = vec!["shop_app".into(), "public".into()];
    read.using = Some("author = current_user".into());
    assert_eq!(
        create_policy(&read).unwrap(),
        [
            r#"CREATE POLICY "read own" ON "public"."posts" AS PERMISSIVE FOR SELECT TO "shop_app", PUBLIC USING (author = current_user)"#
        ]
    );
    let mut write = policy("write", "insert");
    write.permissive = Some(false);
    write.with_check = Some("true".into());
    assert_eq!(
        create_policy(&write).unwrap(),
        [
            r#"CREATE POLICY "write" ON "public"."posts" AS RESTRICTIVE FOR INSERT TO PUBLIC WITH CHECK (true)"#
        ]
    );
    // Expressions a command does not take, and none at all.
    write.using = Some("true".into());
    assert!(create_policy(&write).is_err());
    read.with_check = Some("true".into());
    assert!(create_policy(&read).is_err());
    assert!(create_policy(&policy("p", "all")).is_err());
    let mut unknown = policy("p", "truncate");
    unknown.using = Some("true".into());
    assert!(create_policy(&unknown).is_err());

    let change = PolicyChange {
        name: Some("read mine".into()),
        roles: Some(vec!["current_user".into()]),
        using: Some(Some("true".into())),
        with_check: None,
        dry_run: false,
    };
    assert_eq!(
        alter_policy(("public", "posts", "read own"), &change, None).unwrap(),
        [
            r#"ALTER POLICY "read own" ON "public"."posts" TO CURRENT_USER USING (true)"#,
            r#"ALTER POLICY "read own" ON "public"."posts" RENAME TO "read mine""#,
        ]
    );
    let nothing = PolicyChange {
        name: Some("read own".into()),
        roles: None,
        using: None,
        with_check: None,
        dry_run: true,
    };
    assert!(alter_policy(("public", "posts", "read own"), &nothing, None).is_err());
    assert_eq!(
        drop_policy("public", "posts", "p").unwrap(),
        [r#"DROP POLICY "p" ON "public"."posts""#]
    );
}

#[test]
fn policy_expressions_are_kept_set_or_removed() {
    // Absent, null and a value are three cases (ADR-0126 addendum).
    let change: PolicyChange = serde_json::from_value(json!({ "roles": ["app"] })).unwrap();
    assert_eq!((change.using, change.with_check), (None, None));
    let change: PolicyChange =
        serde_json::from_value(json!({ "using": null, "with_check": "x > 0" })).unwrap();
    assert_eq!(change.using, Some(None));
    assert_eq!(change.with_check, Some(Some("x > 0".into())));
    assert!(change.removes());
    assert!(serde_json::from_value::<PolicyChange>(json!({ "using": 1 })).is_err());

    let all = Policy {
        name: "own".into(),
        command: "all".into(),
        permissive: false,
        roles: vec!["public".into(), "app user".into()],
        using: Some("(owner = CURRENT_USER)".into()),
        with_check: Some("(owner = CURRENT_USER)".into()),
    };
    let target = ("public", "posts", "own");
    // A removal needs the policy as it is.
    let drop_using = PolicyChange {
        using: Some(None),
        ..PolicyChange::default()
    };
    assert!(alter_policy(target, &drop_using, None).is_err());
    // ALTER POLICY cannot remove an expression: drop and create, command, permissive and roles
    // kept.
    assert_eq!(
        alter_policy(target, &drop_using, Some(&all)).unwrap(),
        [
            r#"DROP POLICY "own" ON "public"."posts""#,
            r#"CREATE POLICY "own" ON "public"."posts" AS RESTRICTIVE FOR ALL TO PUBLIC, "app user" WITH CHECK ((owner = CURRENT_USER))"#,
        ]
    );
    // With a new name, roles and the other expression set at the same time.
    let change = PolicyChange {
        name: Some("mine".into()),
        roles: Some(vec!["current_user".into()]),
        using: Some(Some("true".into())),
        with_check: Some(None),
        dry_run: true,
    };
    assert_eq!(
        alter_policy(target, &change, Some(&all)).unwrap(),
        [
            r#"DROP POLICY "own" ON "public"."posts""#,
            r#"CREATE POLICY "mine" ON "public"."posts" AS RESTRICTIVE FOR ALL TO CURRENT_USER USING (true)"#,
        ]
    );
    // Removing an expression the policy does not have changes nothing more: a plain ALTER.
    let read = Policy {
        name: "read".into(),
        command: "select".into(),
        permissive: true,
        roles: vec!["public".into()],
        using: Some("published".into()),
        with_check: None,
    };
    let change = PolicyChange {
        using: Some(Some("published AND words > 0".into())),
        with_check: Some(None),
        ..PolicyChange::default()
    };
    assert_eq!(
        alter_policy(("public", "posts", "read"), &change, Some(&read)).unwrap(),
        [r#"ALTER POLICY "read" ON "public"."posts" USING (published AND words > 0)"#]
    );
    let only_null = PolicyChange {
        with_check: Some(None),
        ..PolicyChange::default()
    };
    assert!(alter_policy(("public", "posts", "read"), &only_null, Some(&read)).is_err());
    // A select policy without USING, or a policy without both, is refused: drop it instead.
    let error = alter_policy(("public", "posts", "read"), &drop_using, Some(&read)).unwrap_err();
    assert!(error.contains("drop the policy"), "{error}");
    let both = PolicyChange {
        using: Some(None),
        with_check: Some(None),
        ..PolicyChange::default()
    };
    assert!(alter_policy(target, &both, Some(&all)).is_err());
    // An expression the command does not take still fails.
    let insert = Policy {
        command: "insert".into(),
        using: None,
        ..all.clone()
    };
    let wrong = PolicyChange {
        using: Some(Some("true".into())),
        with_check: Some(None),
        ..PolicyChange::default()
    };
    assert!(alter_policy(target, &wrong, Some(&insert)).is_err());
}

#[test]
fn several_statements_run_as_one() {
    let one = vec!["SELECT 1".to_owned()];
    assert_eq!(one_statement(&one), "SELECT 1");
    let two = vec!["ALTER TABLE a".to_owned(), "ALTER TABLE b".to_owned()];
    assert_eq!(
        one_statement(&two),
        "DO $opngw$\nBEGIN\n  ALTER TABLE a;\n  ALTER TABLE b;\nEND\n$opngw$"
    );
    // A tag the statements contain is not used.
    let tricky = vec!["SELECT '$opngw$'".to_owned(), "SELECT 2".to_owned()];
    assert!(one_statement(&tricky).starts_with("DO $opngw1$"));
    assert_eq!(script(&two), "ALTER TABLE a;\nALTER TABLE b;");
}

#[test]
fn partial_index_predicates_are_found() {
    assert_eq!(
        index_predicate("CREATE INDEX i ON t (a) WHERE a > 0").as_deref(),
        Some("a > 0")
    );
    assert_eq!(
        index_predicate(r#"CREATE INDEX "where" ON "WHERE" ("a where") where "b" = 'x where y'"#)
            .as_deref(),
        Some(r#""b" = 'x where y'"#)
    );
    assert_eq!(index_predicate("CREATE INDEX i ON t (lower(a))"), None);
    assert_eq!(index_predicate("CREATE INDEX nowhere ON t (a)"), None);
    assert_eq!(
        index_predicate("CREATE INDEX i ON [where] (a)\nWHERE\n  b IS NOT NULL").as_deref(),
        Some("b IS NOT NULL")
    );
}

#[test]
#[allow(clippy::too_many_lines)] // the pragmas' rows
fn sqlite_pragmas_become_a_table() {
    let xinfo = vec![
        vec![
            json!(0),
            json!("id"),
            json!("INTEGER"),
            json!(0),
            json!(null),
            json!(1),
            json!(0),
        ],
        vec![
            json!(1),
            json!("author_id"),
            json!("INTEGER"),
            json!(1),
            json!("0"),
            json!(0),
            json!(0),
        ],
        vec![
            json!(2),
            json!("hidden"),
            json!(""),
            json!(0),
            json!(null),
            json!(0),
            json!(1),
        ],
        vec![
            json!(3),
            json!("slug"),
            json!("TEXT"),
            json!(0),
            json!(null),
            json!(0),
            json!(2),
        ],
    ];
    let keys = vec![
        vec![
            json!(1),
            json!(0),
            json!("tags"),
            json!("a"),
            json!("x"),
            json!("NO ACTION"),
            json!("RESTRICT"),
            json!("NONE"),
        ],
        vec![
            json!(1),
            json!(1),
            json!("tags"),
            json!("b"),
            json!("y"),
            json!("NO ACTION"),
            json!("RESTRICT"),
            json!("NONE"),
        ],
        vec![
            json!(0),
            json!(0),
            json!("users"),
            json!("author_id"),
            json!(null),
            json!("CASCADE"),
            json!("SET NULL"),
            json!("NONE"),
        ],
    ];
    let list = vec![
        vec![
            json!(0),
            json!("posts_live"),
            json!(0),
            json!("c"),
            json!(1),
        ],
        vec![
            json!(1),
            json!("sqlite_autoindex_posts_1"),
            json!(1),
            json!("u"),
            json!(0),
        ],
    ];
    let info = |name: &str| match name {
        "posts_live" => (
            vec![
                vec![json!(0), json!(1), json!("author_id")],
                vec![json!(1), json!(-2), json!(null)],
            ],
            Some(
                "CREATE INDEX posts_live ON posts (author_id, lower(slug)) WHERE slug IS NOT NULL"
                    .to_owned(),
            ),
        ),
        _ => (vec![vec![json!(0), json!(3), json!("slug")]], None),
    };
    let table = sqlite_table(("posts", "table"), (&xinfo, &keys, &list), &info);
    let names: Vec<_> = table.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["id", "author_id", "slug"]);
    assert!(table.columns[0].primary_key);
    assert!(!table.columns[1].nullable);
    assert_eq!(table.columns[1].default.as_deref(), Some("0"));
    assert_eq!(table.columns[2].generated.as_deref(), Some("virtual"));
    assert_eq!(table.foreign_keys.len(), 2);
    let users = &table.foreign_keys[0];
    assert_eq!(users.references.table, "users");
    assert_eq!(users.references.columns.len(), 0);
    assert_eq!(
        (users.on_delete.as_str(), users.on_update.as_str()),
        ("set_null", "cascade")
    );
    assert_eq!(table.foreign_keys[1].columns, ["a", "b"]);
    assert_eq!(table.foreign_keys[1].references.columns, ["x", "y"]);
    assert_eq!(table.indexes[0].name, "posts_live");
    assert_eq!(
        table.indexes[0].columns,
        [Some("author_id".to_owned()), None]
    );
    assert_eq!(
        table.indexes[0].predicate.as_deref(),
        Some("slug IS NOT NULL")
    );
    assert!(table.indexes[1].unique);
    assert_eq!(table.indexes[1].definition, None);
    assert_eq!(table.row_security, None);
}

/// The catalog query and every generated statement against a real PostgreSQL server
/// (`OPNGW_TEST_POSTGRES_URL`, as the store tests; skipped without it), each change applied as
/// the one statement the runner gets.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn postgres_catalog_and_statements_round_trip() {
    use sqlx::{Connection as _, Executor as _};

    let Ok(admin) = std::env::var("OPNGW_TEST_POSTGRES_URL") else {
        return;
    };
    let name = format!("opngw_test_{}", uuid::Uuid::now_v7().simple());
    let mut server = sqlx::PgConnection::connect(&admin).await.unwrap();
    server
        .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .await
        .unwrap();
    let mut url = url::Url::parse(&admin).unwrap();
    url.set_path(&name);
    let mut db = sqlx::PgConnection::connect(url.as_str()).await.unwrap();
    for sql in [
        "CREATE TABLE users (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
         email text NOT NULL, org int)",
        "CREATE TABLE posts (id serial PRIMARY KEY, author_id bigint, \
         title text DEFAULT 'x', published boolean, \
         words int GENERATED ALWAYS AS (length(title)) STORED)",
        r#"CREATE TABLE "My ""Table""" ("a""b" int)"#,
        "CREATE VIEW live AS SELECT * FROM posts WHERE published",
    ] {
        db.execute(sql).await.unwrap();
    }
    let read = async |db: &mut sqlx::PgConnection, table: Option<&str>| {
        let json: String = sqlx::query_scalar(sqlx::AssertSqlSafe(postgres_query("public", table)))
            .fetch_one(&mut *db)
            .await
            .unwrap();
        postgres_tables(&json).unwrap().0
    };
    let apply = async |db: &mut sqlx::PgConnection, statements: Vec<String>| {
        db.execute(sqlx::AssertSqlSafe(one_statement(&statements)))
            .await
            .unwrap();
    };

    let tables = read(&mut db, None).await;
    let names: Vec<_> = tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["My \"Table\"", "live", "posts", "users"]);
    assert_eq!(tables[0].columns[0].name, "a\"b");
    assert_eq!(tables[1].kind, "view");
    let posts = &tables[2];
    assert_eq!(posts.columns[0].kind.as_deref(), Some("integer"));
    assert!(posts.columns[0].primary_key && !posts.columns[0].nullable);
    assert_eq!(posts.columns[2].default.as_deref(), Some("'x'::text"));
    assert_eq!(posts.columns[4].generated.as_deref(), Some("stored"));
    assert_eq!(
        posts.row_security,
        Some(RowSecurity {
            enabled: false,
            forced: false
        })
    );
    assert_eq!(tables[3].columns[0].identity.as_deref(), Some("always"));
    assert_eq!(tables[3].indexes[0].name, "users_pkey");
    assert!(tables[3].indexes[0].primary);

    // Indexes: unique, partial with a method, renamed.
    let mut unique = index("users", &["email"]);
    unique.unique = true;
    apply(&mut db, create_index(Engine::Postgres, &unique).unwrap()).await;
    let mut partial = index("posts", &["author_id", "title"]);
    partial.predicate = Some("published".into());
    partial.method = Some("btree".into());
    apply(&mut db, create_index(Engine::Postgres, &partial).unwrap()).await;
    apply(
        &mut db,
        rename_index("public", "posts_author_id_title_idx", "posts_live").unwrap(),
    )
    .await;
    // Relations: added, changed, read back with the referenced primary key.
    let key = ForeignKeyInput {
        schema: None,
        table: "posts".into(),
        name: None,
        columns: vec!["author_id".into()],
        references: reference("users", &[]),
        on_delete: Some("cascade".into()),
        on_update: None,
        dry_run: false,
    };
    apply(&mut db, add_foreign_key(&key).unwrap()).await;
    let change = ForeignKeyChange {
        name: Some("posts_author".into()),
        columns: vec!["author_id".into()],
        references: reference("users", &["id"]),
        on_delete: Some("set_null".into()),
        on_update: Some("restrict".into()),
        dry_run: false,
    };
    apply(
        &mut db,
        alter_foreign_key(("public", "posts", "posts_author_id_fkey"), &change).unwrap(),
    )
    .await;
    // Row level security and policies (several statements: one DO block).
    apply(
        &mut db,
        row_security(
            "public",
            "posts",
            &RowSecurityInput {
                enabled: true,
                forced: Some(true),
                dry_run: false,
            },
        )
        .unwrap(),
    )
    .await;
    let mut read_live = policy("read live", "select");
    read_live.using = Some("published".into());
    apply(&mut db, create_policy(&read_live).unwrap()).await;
    let mut write = policy("write", "insert");
    write.roles = vec!["current_user".into()];
    write.permissive = Some(false);
    write.with_check = Some("title <> ''".into());
    apply(&mut db, create_policy(&write).unwrap()).await;
    apply(
        &mut db,
        alter_policy(
            ("public", "posts", "read live"),
            &PolicyChange {
                name: Some("read published".into()),
                roles: None,
                using: Some(Some("published AND words > 0".into())),
                with_check: None,
                dry_run: false,
            },
            None,
        )
        .unwrap(),
    )
    .await;

    // Removing an expression (ADR-0126 addendum): the policy as the catalog has it, dropped and
    // created again in one DO block.
    let mut own = policy("own", "update");
    own.using = Some("author_id > 0".into());
    own.with_check = Some("title <> ''".into());
    apply(&mut db, create_policy(&own).unwrap()).await;
    let current = |tables: Vec<SchemaTable>, name: &str| {
        tables[0]
            .policies
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .unwrap()
    };
    let before = current(read(&mut db, Some("posts")).await, "own");
    let drop_using = PolicyChange {
        using: Some(None),
        ..PolicyChange::default()
    };
    let statements = alter_policy(("public", "posts", "own"), &drop_using, Some(&before)).unwrap();
    assert!(statements[0].starts_with("DROP POLICY"), "{statements:?}");
    apply(&mut db, statements).await;
    let after = current(read(&mut db, Some("posts")).await, "own");
    assert_eq!(
        (after.command.as_str(), after.using.as_deref()),
        ("update", None)
    );
    assert_eq!(after.with_check.as_deref(), Some("(title <> ''::text)"));
    // Set USING again and remove WITH CHECK in one change, renamed.
    let swap = PolicyChange {
        name: Some("own rows".into()),
        using: Some(Some("author_id > 1".into())),
        with_check: Some(None),
        ..PolicyChange::default()
    };
    apply(
        &mut db,
        alter_policy(("public", "posts", "own"), &swap, Some(&after)).unwrap(),
    )
    .await;
    let swapped = current(read(&mut db, Some("posts")).await, "own rows");
    assert_eq!(swapped.using.as_deref(), Some("(author_id > 1)"));
    assert_eq!(swapped.with_check, None);
    apply(&mut db, drop_policy("public", "posts", "own rows").unwrap()).await;

    let tables = read(&mut db, Some("posts")).await;
    assert_eq!(tables.len(), 1);
    let posts = &tables[0];
    let live = posts
        .indexes
        .iter()
        .find(|i| i.name == "posts_live")
        .unwrap();
    assert_eq!(
        live.columns,
        [Some("author_id".to_owned()), Some("title".to_owned())]
    );
    assert_eq!(live.predicate.as_deref(), Some("published"));
    assert_eq!(live.method.as_deref(), Some("btree"));
    assert_eq!(posts.foreign_keys.len(), 1);
    let fk = &posts.foreign_keys[0];
    assert_eq!(fk.name.as_deref(), Some("posts_author"));
    assert_eq!(fk.columns, ["author_id"]);
    assert_eq!(
        (
            fk.references.table.as_str(),
            fk.references.columns.as_slice()
        ),
        ("users", ["id".to_owned()].as_slice())
    );
    assert_eq!(
        (fk.on_delete.as_str(), fk.on_update.as_str()),
        ("set_null", "restrict")
    );
    assert_eq!(
        posts.row_security,
        Some(RowSecurity {
            enabled: true,
            forced: true
        })
    );
    assert_eq!(posts.policies.len(), 2);
    let published = &posts.policies[0];
    assert_eq!(published.name, "read published");
    assert_eq!(published.command, "select");
    assert!(published.permissive);
    assert_eq!(published.roles, ["public"]);
    assert_eq!(
        published.using.as_deref(),
        Some("(published AND (words > 0))")
    );
    let write = &posts.policies[1];
    assert_eq!(
        (write.command.as_str(), write.permissive),
        ("insert", false)
    );
    assert_eq!(write.with_check.as_deref(), Some("(title <> ''::text)"));
    assert_eq!(write.roles.len(), 1);
    assert_ne!(write.roles[0], "public");
    let users = read(&mut db, Some("users")).await;
    assert!(
        users[0]
            .indexes
            .iter()
            .any(|i| i.name == "users_email_key" && i.unique && !i.primary)
    );

    // Everything dropped again.
    for statements in [
        drop_policy("public", "posts", "read published").unwrap(),
        drop_policy("public", "posts", "write").unwrap(),
        drop_foreign_key("public", "posts", "posts_author").unwrap(),
        drop_index(Engine::Postgres, "public", "posts_live").unwrap(),
        row_security(
            "public",
            "posts",
            &RowSecurityInput {
                enabled: false,
                forced: Some(false),
                dry_run: false,
            },
        )
        .unwrap(),
    ] {
        apply(&mut db, statements).await;
    }
    let posts = read(&mut db, Some("posts")).await.remove(0);
    assert!(posts.policies.is_empty() && posts.foreign_keys.is_empty());
    assert_eq!(posts.indexes.len(), 1);
    assert_eq!(
        posts.row_security,
        Some(RowSecurity {
            enabled: false,
            forced: false
        })
    );
    // A statement the catalog refuses fails as a whole: nothing of a DO block stays.
    let broken = vec![
        "ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY".to_owned(),
        "ALTER TABLE public.nope ENABLE ROW LEVEL SECURITY".to_owned(),
    ];
    assert!(
        db.execute(sqlx::AssertSqlSafe(one_statement(&broken)))
            .await
            .is_err()
    );
    let posts = read(&mut db, Some("posts")).await.remove(0);
    assert_eq!(posts.row_security.map(|r| r.enabled), Some(false));

    db.close().await.unwrap();
    server
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {name} WITH (FORCE)"
        )))
        .await
        .unwrap();
}
