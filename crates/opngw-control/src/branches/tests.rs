use super::*;

fn entry(kind: &str, name: &str, sql: &str) -> (String, String, String) {
    (kind.to_owned(), name.to_owned(), sql.to_owned())
}

#[test]
fn schema_copies_tables_first_and_leaves_shadow_tables_to_their_virtual_table() {
    let entries = [
        entry(
            "table",
            "users",
            "CREATE TABLE users (id INTEGER PRIMARY KEY)",
        ),
        entry(
            "index",
            "users_name",
            "CREATE INDEX users_name ON users (id)",
        ),
        entry("view", "names", "CREATE VIEW names AS SELECT id FROM users"),
        entry(
            "table",
            "notes",
            "CREATE VIRTUAL TABLE notes USING fts5(body)",
        ),
        entry(
            "table",
            "notes_data",
            "CREATE TABLE 'notes_data'(id INTEGER PRIMARY KEY, block BLOB)",
        ),
        entry(
            "trigger",
            "t",
            "CREATE TRIGGER t AFTER INSERT ON users BEGIN SELECT 1; END",
        ),
        entry(
            "table",
            "orders",
            "CREATE TABLE orders (user INTEGER REFERENCES users)",
        ),
    ];
    assert_eq!(
        ordered_schema(&entries),
        [
            "CREATE TABLE users (id INTEGER PRIMARY KEY)",
            "CREATE VIRTUAL TABLE notes USING fts5(body)",
            "CREATE TABLE orders (user INTEGER REFERENCES users)",
            "CREATE INDEX users_name ON users (id)",
            "CREATE VIEW names AS SELECT id FROM users",
            "CREATE TRIGGER t AFTER INSERT ON users BEGIN SELECT 1; END",
        ]
    );
}

#[test]
fn migration_rows_travel_as_one_json_parameter() {
    let statement = insert_rows(
        "d1_migrations",
        &["id".into(), "name".into(), "applied \"at\"".into()],
        &[
            json!([1, "0001_init.sql", "2026-12-01"]),
            json!([2, "0002.sql", null]),
        ],
    );
    assert_eq!(
        statement["sql"],
        "INSERT INTO \"d1_migrations\" (\"id\", \"name\", \"applied \"\"at\"\"\") \
         SELECT value ->> 0, value ->> 1, value ->> 2 FROM json_each(?1)"
    );
    assert_eq!(
        statement["params"][0],
        "[[1,\"0001_init.sql\",\"2026-12-01\"],[2,\"0002.sql\",null]]"
    );
}

#[test]
fn healthy_instances_are_looked_for_on_the_node() {
    let node = Uuid::from_u128(1);
    let container = |state: &str| ContainerState {
        node_id: node,
        workload_id: "w".into(),
        replica: 0,
        state: state.into(),
        fingerprint: String::new(),
        address: None,
        exit_code: None,
        message: None,
        restart: None,
        isolate_host: None,
        heap: None,
        updated_at: crate::clock::now(),
    };
    assert!(healthy(&[container("healthy")], "w", Some(node)));
    assert!(healthy(&[container("healthy")], "w", None));
    assert!(!healthy(
        &[container("healthy")],
        "w",
        Some(Uuid::from_u128(2))
    ));
    assert!(!healthy(&[container("running")], "w", None));
    assert!(!healthy(&[container("healthy")], "x", None));
}

#[test]
fn a_bucket_the_storage_node_never_receives_fails_after_the_limit() {
    let since = crate::clock::now();
    let limit = BUCKET_ARRIVAL_TIMEOUT;
    assert!(!waited_too_long(since, since, limit));
    assert!(!waited_too_long(
        since,
        since + time::Duration::seconds(119),
        limit
    ));
    assert!(waited_too_long(
        since,
        since + time::Duration::seconds(121),
        limit
    ));
}
