use super::*;

fn app(manifest: &str) -> Application {
    Application {
        id: Uuid::from_u128(7),
        tenant_id: Uuid::from_u128(1),
        name: "shop".into(),
        manifest: manifest.into(),
        created_at: crate::clock::now(),
        updated_at: crate::clock::now(),
    }
}

const MANIFEST: &str = "version: 1\nname: shop\nresources:\n  db: { kind: postgres, version: \"17\" }\n  \
     cache: { kind: postgres, provider: external }\ncomponents:\n  api:\n    kind: worker\n    \
     image: x@sha256:00\n";

#[test]
fn instances_come_from_environments_and_resources() {
    let instances = application_instances(&app(MANIFEST));
    assert_ne!(instances.len(), 0);
    assert!(
        instances
            .iter()
            .all(|i| i.resource == "db" && i.version == "17")
    );
    assert!(instances.iter().all(|i| i.database == "shop"));
    let first = &instances[0];
    assert_eq!(
        first.workload_id,
        crate::hosting::workload_id(
            first.application().map_or(Uuid::nil(), |(id, ..)| id),
            first.application().map_or("", |(.., e)| e),
            "db"
        )
    );
    assert_eq!(first.roles(), ("shop_owner".into(), "shop_app".into()));
}

#[test]
fn job_files_are_not_backups() {
    assert!(job_file("postgres/w/exports/x.dump"));
    assert!(job_file("postgres/w/imports/x"));
    assert!(!job_file("postgres/w/base/1-0000.tar.gz"));
    assert!(!job_file("postgres/w/wal/000000010000000000000001.gz"));
    assert_eq!(format_of(b"PGDMP\x01"), "custom");
    assert_eq!(format_of(b"--\n-- PostgreSQL"), "sql");
}

#[test]
fn backups_are_read_from_base_backup_keys() {
    let now =
        OffsetDateTime::from_unix_timestamp(20 * 86_400).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let day = 86_400_000_u64;
    let keys = vec![
        format!(
            "postgres/w/base/{:013}-000000010000000000000002.tar.gz",
            10 * day
        ),
        format!(
            "postgres/w/base/{:013}-000000010000000000000009.tar.gz",
            19 * day
        ),
        "postgres/w/wal/000000010000000000000009.gz".to_owned(),
    ];
    let b = backups(&keys, "w", now);
    assert_eq!(
        b.latest_base.map(OffsetDateTime::unix_timestamp),
        Some(19 * 86_400)
    );
    // Restores reach back seven days at most.
    assert_eq!(
        b.oldest_restorable.map(OffsetDateTime::unix_timestamp),
        Some(13 * 86_400)
    );
    assert_eq!(backups(&keys[2..], "w", now), Backups::default());
}

#[test]
fn imports_restore_as_the_owner_and_keep_acls_only_with_explicit_grants() {
    let mut instance = application_instances(&app(MANIFEST)).remove(0);
    let script = import_script(&instance, "custom");
    assert!(script.contains("pg_restore -U shop_owner -d opngw_import --no-owner --no-acl"));
    assert!(script.contains("ALTER DEFAULT PRIVILEGES FOR ROLE shop_owner"));
    instance.grants = Grants::Explicit;
    let script = import_script(&instance, "custom");
    assert!(!script.contains("--no-acl"));
    assert!(!script.contains("ALTER DEFAULT PRIVILEGES"));
    let script = import_script(&instance, "sql");
    assert!(script.contains("psql -X -q -v ON_ERROR_STOP=1 -U shop_owner -d opngw_import"));
    assert_eq!(
        export_script(&instance),
        "set -eu\nexec pg_dump -U postgres -d shop -Fc\n"
    );
}

/// Against a real Docker Engine (`OPNGW_TEST_DOCKER=1`, skipped otherwise; the image from
/// `OPNGW_TEST_POSTGRES_IMAGE`, default `postgres:18-alpine`): an instance started like the
/// generated component is exported, changed, and replaced by imports of a custom-format and a
/// plain SQL dump, with an application session open; roles and privileges are those of the
/// init script afterwards, a broken dump leaves the database untouched.
mod docker {
    use super::*;

    const NAME: &str = "opngw-pgjobs-test";

    fn docker(args: &[&str]) -> (bool, String, String) {
        let out = std::process::Command::new("docker")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        )
    }

    /// Runs `script` as `postgres` in the container, like the runner.
    fn job(script: &str) -> Result<Vec<u8>, String> {
        let out = std::process::Command::new("docker")
            .args(["exec", "-u", "postgres", NAME, "sh", "-c", script])
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    /// Copies a dump to the job input path, as the runner does.
    fn input(dump: &[u8]) {
        let dir = std::env::temp_dir().join(format!("opngw-pgjobs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let file = dir.join("input");
        std::fs::write(&file, dump).unwrap_or_else(|e| panic!("{e}"));
        let (ok, _, err) = docker(&[
            "exec",
            NAME,
            "sh",
            "-c",
            "rm -rf /var/lib/postgresql/opngw-job && mkdir /var/lib/postgresql/opngw-job",
        ]);
        assert!(ok, "{err}");
        let (ok, _, err) = docker(&[
            "cp",
            &file.to_string_lossy(),
            &format!("{NAME}:{JOB_INPUT}"),
        ]);
        assert!(ok, "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn sql(user: &str, statement: &str) -> Result<String, String> {
        let (ok, out, err) = docker(&[
            "exec",
            "-u",
            "postgres",
            NAME,
            "psql",
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            user,
            "-d",
            "shop",
            "-Atc",
            statement,
        ]);
        if ok { Ok(out) } else { Err(err) }
    }

    fn ok(user: &str, statement: &str) -> String {
        sql(user, statement).unwrap_or_else(|e| panic!("{statement}: {e}"))
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one end-to-end scenario
    fn exports_and_imports_replace_the_database() {
        if std::env::var("OPNGW_TEST_DOCKER").as_deref() != Ok("1") {
            return;
        }
        let image = std::env::var("OPNGW_TEST_POSTGRES_IMAGE")
            .unwrap_or_else(|_| "postgres:18-alpine".to_owned());
        let manifest = opngw_core::manifest::parse(
            "version: 1\nname: shop\nresources:\n  db: { kind: postgres, owner: bypass-rls }\n\
             components:\n  api:\n    kind: worker\n    image: x@sha256:00\n",
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let db = manifest
            .components
            .iter()
            .find(|c| c.name == "db")
            .unwrap_or_else(|| panic!("no db"));
        let _ = docker(&["rm", "-f", NAME]);
        let _ = docker(&["volume", "rm", NAME]);
        let (started, _, err) = docker(&[
            "run",
            "-d",
            "--name",
            NAME,
            "--init",
            "--security-opt",
            "no-new-privileges:true",
            "-e",
            "POSTGRES_DB=shop",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "PGDATA=/var/lib/postgresql/pgdata",
            "-e",
            "POSTGRES_PASSWORD=x",
            "-e",
            "PG_OWNER_PASSWORD=o",
            "-e",
            "PG_APP_PASSWORD=a",
            "-v",
            &format!("{NAME}:/var/lib/postgresql"),
            &image,
            "sh",
            "-c",
            &db.command[2],
        ]);
        assert!(started, "{err}");
        let mut ready = false;
        for _ in 0..120 {
            let (_, out, err) = docker(&["logs", NAME]);
            if (out.contains("init process complete") || err.contains("init process complete"))
                && sql(
                    "shop_owner",
                    "SELECT rolbypassrls FROM pg_roles WHERE rolname = 'shop_owner'",
                )
                .is_ok_and(|v| v == "t")
            {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        assert!(ready, "{}", docker(&["logs", NAME]).2);
        // What an application's migrations create, as the owner: a table with forced row-level
        // security, a narrower table, a sequence and a function.
        ok(
            "shop_owner",
            "CREATE TABLE t (id serial PRIMARY KEY, tenant text NOT NULL); \
             INSERT INTO t (tenant) SELECT CASE WHEN g % 2 = 0 THEN 'a' ELSE 'b' END \
             FROM generate_series(1, 100) g; \
             ALTER TABLE t ENABLE ROW LEVEL SECURITY; ALTER TABLE t FORCE ROW LEVEL SECURITY; \
             CREATE POLICY p ON t TO shop_app USING (tenant = current_setting('app.tenant')) \
             WITH CHECK (tenant = current_setting('app.tenant')); \
             CREATE TABLE audit (at timestamptz DEFAULT now(), what text); \
             REVOKE UPDATE, DELETE ON audit FROM shop_app; \
             CREATE FUNCTION twice(int) RETURNS int LANGUAGE sql AS 'SELECT $1 * 2';",
        );
        let instance = Instance {
            workload_id: "w".into(),
            source: Source::Application {
                id: Uuid::nil(),
                name: "shop".into(),
                environment: "production".into(),
            },
            role_base: "shop".into(),
            resource: "db".into(),
            version: "18".into(),
            grants: Grants::Default,
            database: "shop".into(),
        };
        let dump = job(&export_script(&instance)).unwrap_or_else(|e| panic!("{e}"));
        assert!(dump.starts_with(b"PGDMP"));
        // Changes after the export are replaced by the import.
        ok(
            "shop_owner",
            "ALTER TABLE t DISABLE ROW LEVEL SECURITY; DELETE FROM t; CREATE TABLE junk (x int)",
        );
        // An application session stays open during the import; it is ended by the swap.
        let (bg, _, err) = docker(&[
            "exec",
            "-d",
            "-u",
            "postgres",
            NAME,
            "psql",
            "-U",
            "shop_app",
            "-d",
            "shop",
            "-c",
            "SELECT pg_sleep(120)",
        ]);
        assert!(bg, "{err}");
        std::thread::sleep(std::time::Duration::from_secs(1));
        input(&dump);
        job(&import_script(&instance, "custom")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "100");
        assert!(sql("shop_owner", "SELECT * FROM junk").is_err());
        let checks = [
            (
                "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop'",
                "shop_owner",
            ),
            (
                "SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'public'",
                "shop_owner",
            ),
            (
                "SELECT string_agg(DISTINCT tableowner, ',') FROM pg_tables WHERE schemaname = 'public'",
                "shop_owner",
            ),
            (
                "SELECT relforcerowsecurity FROM pg_class WHERE relname = 't'",
                "t",
            ),
            (
                "SELECT has_database_privilege('shop_app', 'shop', 'CONNECT')",
                "t",
            ),
            (
                "SELECT count(*) FROM pg_database d, aclexplode(d.datacl) a WHERE d.datname = 'shop' AND a.grantee = 0",
                "0",
            ),
            ("SELECT count(*) FROM pg_default_acl", "3"),
            ("SELECT has_table_privilege('shop_app', 't', 'INSERT')", "t"),
            (
                "SELECT has_function_privilege('shop_app', 'twice(int)', 'EXECUTE')",
                "t",
            ),
            (
                "SELECT count(*) FROM pg_database WHERE datname LIKE 'opngw_%'",
                "0",
            ),
        ];
        for (query, expected) in checks {
            assert_eq!(ok("postgres", query), expected, "{query}");
        }
        // Without grants: explicit, ACLs are not restored: the application role gets the default
        // privileges, also on the narrowed table.
        assert_eq!(
            ok(
                "postgres",
                "SELECT has_table_privilege('shop_app', 'audit', 'DELETE')"
            ),
            "t"
        );
        // The application role is still subject to the policy and cannot create tables.
        assert_eq!(
            ok("shop_app", "SET app.tenant = 'a'; SELECT count(*) FROM t"),
            "50"
        );
        assert!(sql("shop_app", "CREATE TABLE x (y int)").is_err());
        ok(
            "shop_app",
            "SET app.tenant = 'a'; INSERT INTO t (tenant) VALUES ('a')",
        );
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "101");

        // With grants: explicit the dump's grants are restored as they were (including the
        // source's default privileges, which are part of the dump) and none are added.
        let explicit = Instance {
            grants: Grants::Explicit,
            ..instance.clone()
        };
        input(&dump);
        job(&import_script(&explicit, "custom")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ok("postgres", "SELECT count(*) FROM pg_default_acl"), "3");
        assert_eq!(
            ok(
                "postgres",
                "SELECT has_table_privilege('shop_app', 'audit', 'DELETE')"
            ),
            "f"
        );
        assert_eq!(
            ok(
                "postgres",
                "SELECT has_table_privilege('shop_app', 'audit', 'INSERT')"
            ),
            "t"
        );
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "100");

        // Plain SQL (pg_dump -O -x) through psql.
        ok(
            "shop_owner",
            "ALTER TABLE t NO FORCE ROW LEVEL SECURITY; INSERT INTO t (tenant) VALUES ('c'); ALTER TABLE t FORCE ROW LEVEL SECURITY",
        );
        let plain = job("pg_dump -U postgres -d shop -O -x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(format_of(&plain), "sql");
        ok("shop_owner", "CREATE TABLE junk (x int)");
        input(&plain);
        job(&import_script(&instance, "sql")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "101");
        assert!(sql("shop_owner", "SELECT * FROM junk").is_err());
        assert_eq!(
            ok(
                "postgres",
                "SELECT has_table_privilege('shop_app', 't', 'SELECT')"
            ),
            "t"
        );

        // A broken dump fails before the swap: the database stays as it was.
        input(b"CREATE TABLE ok (x int);\nTHIS IS NOT SQL;\n");
        let error = job(&import_script(&instance, "sql"))
            .err()
            .unwrap_or_default();
        assert!(error.contains("syntax error"), "{error}");
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "101");
        input(b"PGDMP-garbage");
        assert!(job(&import_script(&instance, "custom")).is_err());
        assert_eq!(
            ok(
                "postgres",
                "SELECT count(*) FROM pg_database WHERE datname LIKE 'opngw_%'"
            ),
            "0"
        );
        // A dump cannot act as the superuser: objects of another owner fail the import.
        input(b"CREATE ROLE intruder SUPERUSER;\n");
        assert!(job(&import_script(&instance, "sql")).is_err());
        assert_eq!(
            ok(
                "postgres",
                "SELECT count(*) FROM pg_roles WHERE rolname = 'intruder'"
            ),
            "0"
        );
        // An import interrupted between the renames is repaired by the next one.
        ok("postgres", "SELECT 1");
        let (renamed, _, err) = docker(&[
            "exec",
            "-u",
            "postgres",
            NAME,
            "psql",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-c",
            "ALTER DATABASE shop RENAME TO opngw_previous",
        ]);
        assert!(renamed, "{err}");
        input(&dump);
        job(&import_script(&instance, "custom")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ok("shop_owner", "SELECT count(*) FROM t"), "100");

        let _ = docker(&["rm", "-f", NAME]);
        let _ = docker(&["volume", "rm", NAME]);
    }
}

/// Against a real Docker Engine (`OPNGW_TEST_DOCKER=1` and `psql` on the path, skipped
/// otherwise): the workload of a standalone database starts like the runner starts it, its roles
/// log in with their passwords over TCP (as the gateway passes connections on), and an export and
/// an import replace its data.
#[test]
#[allow(clippy::too_many_lines)] // one end-to-end scenario
fn standalone_workloads_run_and_take_imports() {
    if std::env::var("OPNGW_TEST_DOCKER").as_deref() != Ok("1") {
        return;
    }
    let name = "opngw-pg-standalone-test";
    let docker = |args: &[&str]| {
        let out = std::process::Command::new("docker")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        )
    };
    let id = Uuid::from_u128(0x1234);
    let workload = standalone_workload(
        (id, Uuid::from_u128(1)),
        "orders-db",
        "18",
        (Grants::Default, opngw_core::manifest::Owner::BypassRls),
        "postgres:18-alpine",
    );
    let passwords = new_passwords();
    let _ = docker(&["rm", "-f", name]);
    let _ = docker(&["volume", "rm", name]);
    let mut args: Vec<String> = [
        "run",
        "-d",
        "--name",
        name,
        "--init",
        "-p",
        "127.0.0.1::5432",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for (key, value) in workload.env.iter().chain(passwords.iter()) {
        args.push("-e".into());
        args.push(format!("{key}={value}"));
    }
    args.extend([
        "-v".into(),
        format!("{name}:{}", workload.volumes[0].path),
        workload.image.clone(),
    ]);
    args.extend(workload.command.iter().cloned());
    let (ok, _, err) = docker(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(ok, "{err}");
    let (_, port, _) = docker(&["port", name, "5432/tcp"]);
    let port = port.rsplit(':').next().unwrap_or_default().to_owned();
    let psql = |role: &str, password: &str, sql: &str| {
        let out = std::process::Command::new("psql")
            .env("PGPASSWORD", password)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &port,
                "-U",
                role,
                "-d",
                "orders_db",
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-Atc",
                sql,
            ])
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    };
    let owner = passwords["PG_OWNER_PASSWORD"].clone();
    let app = passwords["PG_APP_PASSWORD"].clone();
    let mut ready = false;
    for _ in 0..120 {
        if psql(
            "orders_db_owner",
            &owner,
            "SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .is_ok_and(|v| v == "t")
        {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(ready, "{}", docker(&["logs", name]).2);
    psql(
        "orders_db_owner",
        &owner,
        "CREATE TABLE o (id int); INSERT INTO o SELECT generate_series(1, 10)",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        psql("orders_db_app", &app, "SELECT count(*) FROM o").as_deref(),
        Ok("10")
    );
    assert!(psql("orders_db_app", "wrong", "SELECT 1").is_err());
    assert!(psql("orders_db_app", &app, "CREATE TABLE x (y int)").is_err());

    let instance = standalone_instance(&PostgresInstance {
        id,
        tenant_id: Uuid::from_u128(1),
        name: "orders-db".into(),
        version: "18".into(),
        grants: "default".into(),
        owner: "bypass-rls".into(),
        allow: Vec::new(),
        host: None,
        workload_id: workload.id.clone(),
        node_id: Uuid::nil(),
        spec: workload.clone(),
        sealed_secrets: Vec::new(),
        created_by: None,
        created_at: crate::clock::now(),
    });
    let run = |script: &str| {
        let out = std::process::Command::new("docker")
            .args(["exec", "-u", "postgres", name, "sh", "-c", script])
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let dump = run(&export_script(&instance));
    psql("orders_db_owner", &owner, "DELETE FROM o").unwrap_or_else(|e| panic!("{e}"));
    let dir = std::env::temp_dir().join(format!("opngw-pg-standalone-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(dir.join("input"), &dump).unwrap_or_else(|e| panic!("{e}"));
    let (ok, _, err) = docker(&["exec", name, "mkdir", "-p", "/var/lib/postgresql/opngw-job"]);
    assert!(ok, "{err}");
    let (ok, _, err) = docker(&[
        "cp",
        &dir.join("input").to_string_lossy(),
        &format!("{name}:{JOB_INPUT}"),
    ]);
    assert!(ok, "{err}");
    run(&import_script(&instance, "custom"));
    assert_eq!(
        psql("orders_db_app", &app, "SELECT count(*) FROM o").as_deref(),
        Ok("10")
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = docker(&["rm", "-f", name]);
    let _ = docker(&["volume", "rm", name]);
}

#[test]
fn branch_exports_copy_within_the_limit_or_keep_only_the_migration_history() {
    let manifest = opngw_core::manifest::parse(MANIFEST).unwrap();
    let preview =
        environment_instance(Uuid::from_u128(7), &manifest, "production-pr-3", "db").unwrap();
    assert_eq!(
        preview.workload_id,
        crate::hosting::workload_id(Uuid::from_u128(7), "production-pr-3", "db")
    );
    assert!(environment_instance(Uuid::from_u128(7), &manifest, "production", "cache").is_none());
    let copy = branch_export_script(&preview, opngw_core::manifest::BranchMode::Copy);
    assert!(
        copy.contains("pg_database_size(current_database())"),
        "{copy}"
    );
    assert!(
        copy.contains(&format!("-gt {MAX_BRANCH_COPY_BYTES} ]")),
        "{copy}"
    );
    assert!(
        copy.ends_with("exec pg_dump -U postgres -d shop -Fc\n"),
        "{copy}"
    );
    let schema = branch_export_script(&preview, opngw_core::manifest::BranchMode::Schema);
    assert!(!schema.contains("pg_database_size"), "{schema}");
    assert!(
        schema.contains("'_prisma_migrations', '__drizzle_migrations'"),
        "{schema}"
    );
    assert!(
        schema.contains("set -- \"$@\" \"--exclude-table-data=$table\""),
        "{schema}"
    );
    assert!(
        schema.ends_with("exec pg_dump -U postgres -d shop -Fc \"$@\"\n"),
        "{schema}"
    );
    let drop = drop_script(&preview);
    assert!(
        drop.contains("DROP DATABASE IF EXISTS shop WITH (FORCE)"),
        "{drop}"
    );
    assert!(
        drop.contains("'CHECKPOINT'") && drop.contains("pg_switch_wal()"),
        "{drop}"
    );
    assert!(drop.contains("find /var/lib/postgresql/archive "), "{drop}");
}
