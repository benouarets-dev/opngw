//! Backup/restore and schema upgrade-path tests (M10).

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::path::PathBuf;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_control::audit::{self, AuditEntry};
use opngw_control::ca;
use opngw_control::clock;
use opngw_control::domain::{Organization, Tenant, User};
use opngw_control::gateway::{Api, LoginUpstream, Pool, Route, TenantRouting};
use opngw_control::store::{
    Bootstrap, ConfigStore, PkiStore, SqliteStore, Store, StoredCa, StoredPasskey,
};
use opngw_control::sync::Signer;
use opngw_core::audit::{
    ExportCheckpoint, ExportHeader, ExportLine, ExportScope, signature_valid, verify_export,
};
use opngw_core::auth::RouteAccess;
use opngw_core::config::UpstreamProtocol;
use opngw_pki::vault::Vault;
use opngw_pki::{Authority, KeyAlgorithm, KeySource, LeafRequest, Profile, Revocation};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("opngw-{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sqlite_url(path: &std::path::Path) -> String {
    format!("sqlite://{}", path.display())
}

#[tokio::test]
async fn online_backup_and_restore_preserves_state_pki_and_audit_chain() {
    let live_dir = TempDir::new("backup-live");
    let restore_dir = TempDir::new("backup-restore");

    let live_db = live_dir.path().join("control.db");
    let live_signing_key = live_dir.path().join("sync-signing.pk8");
    let live_master_key = live_dir.path().join("pki-master.key");

    let store = SqliteStore::open(&sqlite_url(&live_db)).await.unwrap();
    let signer = std::sync::Arc::new(Signer::load_or_create(&live_signing_key).unwrap());
    let vault = Vault::load_or_create(&live_master_key).unwrap();

    // 1. Bootstrap organization, tenant, super admin.
    let now = clock::now();
    let admin = User {
        id: Uuid::now_v7(),
        email: "ops@example.com".into(),
        display_name: "Ops".into(),
        super_admin: true,
        platform_admin: true,
        sso_idp_id: None,
        created_at: now,
    };
    let org = Organization {
        id: Uuid::now_v7(),
        name: "Acme".into(),
        slug: "acme".into(),
        created_at: now,
    };
    let tenant = Tenant {
        id: Uuid::now_v7(),
        organization_id: org.id,
        name: "Prod".into(),
        slug: "prod".into(),
        created_at: now,
        region: None,
    };
    store
        .bootstrap(&Bootstrap {
            user: admin.clone(),
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id: admin.id,
                name: "yubikey".into(),
                credential_id: Uuid::now_v7().to_string(),
                credential: "{}".into(),
                created_at: now,
                last_used_at: None,
            },
            organization: org.clone(),
            tenant: tenant.clone(),
        })
        .await
        .unwrap();

    // 2. Initialize PKI authorities sealed with vault master key.
    let root = Authority::new_root("opngw Test Root", KeyAlgorithm::EcdsaP256, 3650).unwrap();
    let infra = root
        .new_intermediate("opngw Test Infra", KeyAlgorithm::EcdsaP256, 365)
        .unwrap();
    let tenant_ca = root
        .new_intermediate("opngw Test Tenant", KeyAlgorithm::EcdsaP256, 365)
        .unwrap();
    let cas = vec![
        StoredCa {
            id: "root".into(),
            parent_id: None,
            cert_der: root.cert.as_ref().to_vec(),
            sealed_key: Some(vault.seal("ca:root", &root.key_pkcs8()).unwrap()),
            crl_number: 0,
            offline_crl: None,
        },
        StoredCa {
            id: "infra".into(),
            parent_id: Some("root".into()),
            cert_der: infra.cert.as_ref().to_vec(),
            sealed_key: Some(vault.seal("ca:infra", &infra.key_pkcs8()).unwrap()),
            crl_number: 0,
            offline_crl: None,
        },
        StoredCa {
            id: "tenant".into(),
            parent_id: Some("root".into()),
            cert_der: tenant_ca.cert.as_ref().to_vec(),
            sealed_key: Some(vault.seal("ca:tenant", &tenant_ca.key_pkcs8()).unwrap()),
            crl_number: 0,
            offline_crl: None,
        },
    ];
    store
        .create_authorities(&cas, AuditEntry::new(Some(admin.id), "pki.setup", "pki"))
        .await
        .unwrap();

    // 3. Create pool, API, route, deploy signed snapshot, and sign an audit checkpoint.
    let pool = Pool {
        id: Uuid::now_v7(),
        tenant_id: tenant.id,
        name: "backend".into(),
        targets: vec!["127.0.0.1:9000".into()],
        health_check: None,
        tls: false,
        protocol: UpstreamProtocol::Http1,
        circuit_breaker: None,
        slow_start_ms: None,
        updated_at: now,
    };
    store
        .save_pool(
            &pool,
            true,
            AuditEntry::new(Some(admin.id), "pool.create", "pool").tenant(tenant.id),
        )
        .await
        .unwrap();
    let api = Api {
        id: Uuid::now_v7(),
        tenant_id: tenant.id,
        name: "orders".into(),
        schema: None,
        versions: vec![],
        created_at: now,
    };
    store
        .create_api(
            &api,
            AuditEntry::new(Some(admin.id), "api.create", "api").tenant(tenant.id),
        )
        .await
        .unwrap();
    let route = Route {
        id: Uuid::now_v7(),
        tenant_id: tenant.id,
        api_id: api.id,
        host: Some("api.example.com".into()),
        prefix: "/orders".into(),
        pool_id: pool.id,
        strip_prefix: false,
        access: RouteAccess {
            public: true,
            ..RouteAccess::default()
        },
        rate_limits: vec![],
        quotas: vec![],
        max_body_bytes: None,
        version: None,
        timeout_ms: None,
        retries: None,
        rewrite: None,
        cors: None,
        websockets: false,
        crs: None,
        waiting_room: None,
        cache: None,
        wasm_plugins: vec![],
        updated_at: now,
    };
    store
        .save_route(
            &route,
            true,
            AuditEntry::new(Some(admin.id), "route.create", "route").tenant(tenant.id),
        )
        .await
        .unwrap();

    let draft = store.draft(tenant.id).await.unwrap();
    let routing = TenantRouting::from_draft(&draft, &[]).unwrap();
    let login = LoginUpstream::default();
    let deploy_signer = std::sync::Arc::clone(&signer);
    let (deployment, snapshot) = store
        .deploy(
            tenant.id,
            admin.id,
            &routing,
            Some(&draft),
            &move |version, input| {
                let built = opngw_control::gateway::merge(version, input, &login)?;
                deploy_signer.sign(&built)
            },
            AuditEntry::new(Some(admin.id), "tenant.deploy", "deploy").tenant(tenant.id),
        )
        .await
        .unwrap();
    assert_eq!(deployment.revision, 1);

    let checkpoint_seq = audit::checkpoint(&store, &signer).await.unwrap();
    assert!(checkpoint_seq.is_some());

    // 4. Take an online backup via a second concurrent handle while the live store stays open.
    let backup_db = restore_dir.path().join("control.db");
    let backup_handle = SqliteStore::open(&sqlite_url(&live_db)).await.unwrap();
    backup_handle.backup(&backup_db).await.unwrap();

    // Backup refuses to silently overwrite an existing file.
    assert!(backup_handle.backup(&backup_db).await.is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup database must have mode 0600");
    }

    // Copy signing and vault keys into restore_dir (without copying any WAL/SHM files).
    let restored_signing_key = restore_dir.path().join("sync-signing.pk8");
    let restored_master_key = restore_dir.path().join("pki-master.key");
    std::fs::copy(&live_signing_key, &restored_signing_key).unwrap();
    std::fs::copy(&live_master_key, &restored_master_key).unwrap();

    // Mutate the live DB after the backup to ensure the restored copy is fully isolated.
    store
        .create_api(
            &Api {
                id: Uuid::now_v7(),
                tenant_id: tenant.id,
                name: "post-backup-only".into(),
                schema: None,
                versions: vec![],
                created_at: clock::now(),
            },
            AuditEntry::new(Some(admin.id), "api.create", "api-after-backup").tenant(tenant.id),
        )
        .await
        .unwrap();
    drop(backup_handle);
    drop(store);

    // 5. Open the restored installation and verify every invariant.
    let restored = SqliteStore::open(&sqlite_url(&backup_db)).await.unwrap();
    restored.integrity_check().await.unwrap();

    let restored_signer = Signer::load_or_create(&restored_signing_key).unwrap();
    let restored_vault = Vault::load_or_create(&restored_master_key).unwrap();
    assert_eq!(restored_signer.public_key(), signer.public_key());

    let restored_apis = restored.apis(tenant.id).await.unwrap();
    assert_eq!(restored_apis.len(), 1);
    assert_eq!(restored_apis[0].name, "orders");

    let restored_routes = restored.routes(tenant.id).await.unwrap();
    assert_eq!(restored_routes.len(), 1);
    assert_eq!(restored_routes[0].prefix, "/orders");

    // Snapshot exists and its Ed25519 signature still verifies under the restored signing key.
    let restored_snap = restored.latest_snapshot().await.unwrap().unwrap();
    assert_eq!(restored_snap.version, snapshot.version);
    assert_eq!(restored_snap.bytes, snapshot.bytes);
    assert!(signature_valid(
        &restored_signer.public_key(),
        &restored_snap.bytes,
        &STANDARD.encode(&restored_snap.signature),
    ));

    // PKI CA unseals with the restored master key and can issue a new leaf certificate.
    let restored_tenant_ca = ca::load(&restored, Some(&restored_vault), "tenant")
        .await
        .unwrap();
    let leaf = restored_tenant_ca
        .issue(
            &LeafRequest {
                profile: Profile::Server,
                common_name: "orders.internal".into(),
                subject_alt_names: vec!["orders.internal".into()],
                validity_days: 30,
                key: KeySource::Generate(KeyAlgorithm::EcdsaP256),
            },
            &Revocation::default(),
        )
        .unwrap();
    assert_ne!(leaf.cert.as_ref().len(), 0);

    // Wrong master key cannot unseal the restored PKI.
    let wrong_vault = Vault::load_or_create(&restore_dir.path().join("wrong.key")).unwrap();
    assert!(
        ca::load(&restored, Some(&wrong_vault), "tenant")
            .await
            .is_err()
    );

    // Audit hash chain and signed checkpoints verify offline cleanly.
    let records = restored.audit_export(None).await.unwrap();
    let checkpoints = restored.audit_checkpoints().await.unwrap();
    assert_ne!(records.len(), 0);
    assert_ne!(checkpoints.len(), 0);

    let mut lines = Vec::new();
    lines.push(
        serde_json::to_string(&ExportLine::Header(ExportHeader {
            format: 1,
            scope: ExportScope::Platform,
            public_key: restored_signer.public_key(),
            exported_at: clock::format(clock::now()),
        }))
        .unwrap(),
    );
    for r in records {
        lines.push(serde_json::to_string(&ExportLine::Record(r)).unwrap());
    }
    for cp in checkpoints {
        lines.push(
            serde_json::to_string(&ExportLine::Checkpoint(ExportCheckpoint {
                seq: cp.seq,
                hash: audit::hex(&cp.hash),
                // As the audit export writes it: RFC 3339, the form the checkpoint was signed in
                // (fixed three fractional digits would differ for times like .120).
                at: cp
                    .at
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
                signature: STANDARD.encode(&cp.signature),
            }))
            .unwrap(),
        );
    }
    let summary = verify_export(
        lines.iter().map(String::as_str),
        Some(&restored_signer.public_key()),
    )
    .unwrap();
    assert!(summary.records >= 5);
    assert!(summary.checkpoints >= 1);
}

#[tokio::test]
async fn upgrade_path_migrates_populated_v2_database_to_latest() {
    let dir = TempDir::new("upgrade-path");
    let db_path = dir.path().join("control.db");
    let url = sqlite_url(&db_path);

    // 1. Create a legacy M2 database (migrations 0001 and 0002 only).
    let options = SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .unwrap();

    let mut applied = 0usize;
    for migration in SqliteStore::migrations().iter().take(2) {
        sqlx::raw_sql(migration.sql.clone())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
             VALUES (?, ?, 1, ?, 0)",
        )
        .bind(migration.version)
        .bind(migration.description.as_ref())
        .bind(migration.checksum.as_ref())
        .execute(&pool)
        .await
        .unwrap();
        applied += 1;
    }
    assert_eq!(applied, 2);

    // 2. Seed realistic M2 data into the v2 schema.
    let now = clock::format(clock::now());
    let org_id = Uuid::now_v7().to_string();
    let tenant_id = Uuid::now_v7().to_string();
    let user_id = Uuid::now_v7().to_string();
    let pool_id = Uuid::now_v7().to_string();
    let api_id = Uuid::now_v7().to_string();
    let route_id = Uuid::now_v7().to_string();
    let node_id = Uuid::now_v7().to_string();
    let passkey_id = Uuid::now_v7().to_string();

    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'Legacy Org', 'legacy', ?)",
    )
    .bind(&org_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenants (id, organization_id, name, slug, created_at) VALUES (?, ?, 'Default', 'default', ?)",
    )
    .bind(&tenant_id)
    .bind(&org_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, email, display_name, super_admin, created_at) VALUES (?, 'legacy@example.com', 'Legacy Admin', 1, ?)",
    )
    .bind(&user_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
    )
    .bind(&org_id)
    .bind(&user_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, name, credential_id, credential, created_at) VALUES (?, ?, 'key1', 'cred-legacy', '{}', ?)",
    )
    .bind(&passkey_id)
    .bind(&user_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(vec![9u8; 32])
    .bind(&user_id)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO target_pools (id, tenant_id, name, created_at, updated_at) VALUES (?, ?, 'legacy-pool', ?, ?)",
    )
    .bind(&pool_id)
    .bind(&tenant_id)
    .bind(&now)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO targets (pool_id, address, position) VALUES (?, '127.0.0.1:8080', 0)")
        .bind(&pool_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO apis (id, tenant_id, name, created_at) VALUES (?, ?, 'legacy-api', ?)",
    )
    .bind(&api_id)
    .bind(&tenant_id)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO routes (id, tenant_id, api_id, host, prefix, pool_id, strip_prefix, created_at, updated_at) VALUES (?, ?, ?, 'legacy.example.com', '/v1', ?, 0, ?, ?)",
    )
    .bind(&route_id)
    .bind(&tenant_id)
    .bind(&api_id)
    .bind(&pool_id)
    .bind(&now)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nodes (id, name, role, token_hash, created_at) VALUES (?, 'gw-legacy', 'gateway', ?, ?)",
    )
    .bind(&node_id)
    .bind(vec![7u8; 32])
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // 3. Upgrade the populated v2 database all the way to the latest migration via SqliteStore::open.
    let upgraded = SqliteStore::open(&url).await.unwrap();
    upgraded.integrity_check().await.unwrap();

    let org_uuid = Uuid::parse_str(&org_id).unwrap();
    let tenant_uuid = Uuid::parse_str(&tenant_id).unwrap();

    let loaded_user = upgraded
        .user_by_email("legacy@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(loaded_user.super_admin);

    let loaded_org = upgraded.organization(org_uuid).await.unwrap().unwrap();
    assert_eq!(loaded_org.slug, "legacy");

    let loaded_pools = upgraded.pools(tenant_uuid).await.unwrap();
    assert_eq!(loaded_pools.len(), 1);
    assert_eq!(loaded_pools[0].name, "legacy-pool");
    assert_eq!(loaded_pools[0].targets, vec!["127.0.0.1:8080"]);

    let loaded_routes = upgraded.routes(tenant_uuid).await.unwrap();
    assert_eq!(loaded_routes.len(), 1);
    assert_eq!(loaded_routes[0].prefix, "/v1");

    // 4. Re-opening an already upgraded database is idempotent.
    let reopened = SqliteStore::open(&url).await.unwrap();
    reopened.integrity_check().await.unwrap();
    assert_eq!(reopened.user_count().await.unwrap(), 1);
}
