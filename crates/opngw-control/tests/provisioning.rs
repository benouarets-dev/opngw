//! Node provisioning (ADR-0119) over HTTP and through the worker, against a fake provider:
//! provisioning jobs with single-use setup keys, enrollment, cleanup on failure, decommissioning
//! with drain, node pools and their reconciliation, and the audit of provider calls.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{Organization, Surface, Tenant, User};
use opngw_control::providers::{
    FirewallRule, InfrastructureProvider, LoadBalancerSpec, Machine, MachineSpec, MachineStatus,
    NetworkSpec, ProviderError, ProviderKind, ProviderRecord,
};
use opngw_control::provisioning::{self, Providers};
use opngw_control::store::{
    Bootstrap, ConfigStore, JobState, ProvisioningStore, Session, SqliteStore, Store, StoredPasskey,
};
use opngw_control::sync::{Signer, SyncHub};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

const ORIGIN: &str = "http://localhost:3000";
const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

/// A provider that keeps machines in memory and records every call.
#[derive(Default)]
struct Fake {
    machines: Mutex<Vec<Machine>>,
    specs: Mutex<Vec<(Uuid, MachineSpec)>>,
    deleted: Mutex<Vec<String>>,
    fail_create: AtomicBool,
}

#[async_trait::async_trait]
impl InfrastructureProvider for Fake {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Docker
    }
    async fn create_machine(&self, id: Uuid, spec: &MachineSpec) -> Result<Machine, ProviderError> {
        self.specs.lock().unwrap().push((id, spec.clone()));
        if self.fail_create.load(Ordering::SeqCst) {
            return Err(ProviderError::safe("out of capacity"));
        }
        let machine = Machine {
            id: format!("m-{}", id.simple()),
            name: spec.name.clone(),
            location: spec.location.clone(),
            size: spec.size.clone(),
            status: MachineStatus::Running,
            public_ipv4: None,
            private_ipv4: None,
            labels: [("com.opngw.resource".to_owned(), id.to_string())].into(),
        };
        self.machines.lock().unwrap().push(machine.clone());
        Ok(machine)
    }
    async fn list_machines(&self) -> Result<Vec<Machine>, ProviderError> {
        Ok(self.machines.lock().unwrap().clone())
    }
    async fn delete_machine(&self, _: Uuid, provider_id: &str) -> Result<(), ProviderError> {
        self.machines
            .lock()
            .unwrap()
            .retain(|m| m.id != provider_id);
        self.deleted.lock().unwrap().push(provider_id.to_owned());
        Ok(())
    }
    async fn ensure_network(&self, _: Uuid, _: &NetworkSpec) -> Result<String, ProviderError> {
        unimplemented!()
    }
    async fn delete_network(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        unimplemented!()
    }
    async fn ensure_load_balancer(
        &self,
        _: Uuid,
        _: &LoadBalancerSpec,
    ) -> Result<String, ProviderError> {
        unimplemented!()
    }
    async fn delete_load_balancer(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        unimplemented!()
    }
    async fn ensure_placement_group(&self, _: Uuid, _: &str) -> Result<String, ProviderError> {
        unimplemented!()
    }
    async fn delete_placement_group(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        unimplemented!()
    }
    async fn apply_firewall(
        &self,
        _: Uuid,
        _: Option<&str>,
        _: &[FirewallRule],
    ) -> Result<String, ProviderError> {
        unimplemented!()
    }
    async fn reserve_floating_ip(
        &self,
        _: Uuid,
        _: &str,
    ) -> Result<(String, String), ProviderError> {
        unimplemented!()
    }
    async fn release_floating_ip(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        unimplemented!()
    }
}

struct FakeProviders(Arc<Fake>);

#[async_trait::async_trait]
impl Providers for FakeProviders {
    async fn open(
        &self,
        _: &AppState,
        _: &ProviderRecord,
    ) -> Result<Arc<dyn InfrastructureProvider>, ProviderError> {
        Ok(self.0.clone())
    }
}

struct Harness {
    platform: Router,
    tenant: Router,
    state: Arc<AppState>,
    store: Arc<SqliteStore>,
    admin: String,
    owner: String,
}

async fn session(store: &SqliteStore, user: Uuid, surface: Surface) -> String {
    let token = Token::generate();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: user,
                expires_at: clock::now() + clock::hours(1),
                last_seen_at: clock::now(),
                created_at: clock::now(),
                persistent: false,
                surface,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

async fn harness() -> Harness {
    let store = Arc::new(SqliteStore::open_for_tests().await.unwrap());
    let admin = User {
        id: Uuid::now_v7(),
        email: "admin@example.com".into(),
        display_name: "admin".into(),
        super_admin: true,
        platform_admin: true,
        sso_idp_id: None,
        created_at: clock::now(),
    };
    let organization = Organization {
        id: Uuid::now_v7(),
        name: "Acme".into(),
        slug: "acme".into(),
        created_at: clock::now(),
    };
    let organization_id = organization.id;
    store
        .bootstrap(&Bootstrap {
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id: admin.id,
                name: "test".into(),
                credential_id: Uuid::now_v7().to_string(),
                credential: "{}".into(),
                created_at: clock::now(),
                last_used_at: None,
            },
            user: admin.clone(),
            organization,
            tenant: Tenant {
                id: Uuid::now_v7(),
                organization_id,
                name: "Default".into(),
                slug: "default".into(),
                created_at: clock::now(),
                region: None,
            },
        })
        .await
        .unwrap();
    let owner = session(&store, admin.id, Surface::Tenant).await;
    let platform_session = session(&store, admin.id, Surface::Platform).await;
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[7; 32]).unwrap());
    let billing = Arc::new(opngw_control::billing::Billing::new(
        store.clone(),
        Some(vault.clone()),
        opngw_control::billing::Endpoints {
            stripe: "http://127.0.0.1:9".into(),
            mollie: "http://127.0.0.1:9".into(),
        },
        ORIGIN,
    ));
    let origin = Url::parse(ORIGIN).unwrap();
    let hub = Arc::new(SyncHub::new(None));
    let signer = Arc::new(Signer::ephemeral());
    let apps = Arc::new(
        opngw_control::apps::Apps::new(
            store.clone(),
            &opngw_control::config::PushConfig {
                enabled: false,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let updates = Arc::new(opngw_control::updates::Updates::new(None, store.clone()));
    let state = |surface: Surface| {
        Arc::new(AppState {
            analytics_engine: opngw_control::analytics_engine::AnalyticsEngineConfig::default(),
            realtime: Arc::default(),
            config: store.clone(),
            pki: store.clone(),
            acme: store.clone(),
            infrastructure: store.clone(),
            secrets: store.clone(),
            applications: store.clone(),
            hosting: store.clone(),
            github: store.clone(),
            hosting_config: None,
            runners: store.clone(),
            runner_hub: Arc::default(),
            storage: store.clone(),
            storage_hub: Arc::default(),
            databases: store.clone(),
            database_hub: Arc::default(),
            transfer: store.clone(),
            transfer_dir: std::env::temp_dir(),
            acme_wake: Arc::new(tokio::sync::Notify::new()),
            acme_enabled: false,
            dns_webhooks: Vec::new(),
            dns_technitium: Vec::new(),
            acme_server: store.clone(),
            sso: store.clone(),
            realms: store.clone(),
            realm_orgs: store.clone(),
            realm_attributes: store.clone(),
            realm_federation: store.clone(),
            realm_sso: store.clone(),
            billing: billing.clone(),
            realm_ceremonies: api::login::Ceremonies::default(),
            login: api::login::LoginSettings::default(),
            mail: None,
            email: None,
            scim: store.clone(),
            oidc: opngw_control::sso::oidc::Client::default(),
            dns: Arc::new(opngw_control::domains::StaticDns::default()),
            vault: Some(vault.clone()),
            pki_public_url: None,
            signer: signer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            webauthn: WebauthnBuilder::new("localhost", &origin)
                .unwrap()
                .build()
                .unwrap(),
            ceremonies: Ceremonies::default(),
            origin: ORIGIN.into(),
            tenant_origin: ORIGIN.into(),
            surface,
            sessions: SessionConfig::default(),
            organizations: opngw_control::config::OrganizationsConfig::default(),
            registry: None,
            registry_store: store.clone(),
            apps: apps.clone(),
            updates: updates.clone(),
            trusted_domains: Vec::new(),
        })
    };
    let platform_state = state(Surface::Platform);
    Harness {
        platform: api::router(Arc::clone(&platform_state)),
        tenant: api::router(state(Surface::Tenant)),
        state: platform_state,
        store,
        admin: platform_session,
        owner,
    }
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    session: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"));
    if method != "GET" {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn provider(h: &Harness) -> String {
    let (status, created) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/providers",
        &h.admin,
        Some(json!({
            "name": "lab",
            "kind": "docker",
            "settings": {
                "socket_path": "/var/run/docker.sock",
                "sync_ca_pem": CA,
                "images": { "gateway": "opngw/gateway:local", "edge": "opngw/edge:local" },
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["id"].as_str().unwrap().to_owned()
}

/// Joins the node a machine's bootstrap describes and lets it report once.
async fn enroll(h: &Harness, spec: &MachineSpec) -> Uuid {
    let secret = &spec.bootstrap.as_ref().unwrap().env["OPNGW_SETUP_KEY"];
    let node = h
        .store
        .join_node(
            &opngw_control::auth::hash_token(secret),
            &spec.name,
            &Token::generate().hash,
        )
        .await
        .unwrap()
        .expect("the job's setup key admits one node");
    h.store.node_seen(node.id, "test").await.unwrap();
    node.id
}

async fn audit_actions(h: &Harness) -> Vec<(String, String, Value)> {
    h.store
        .audit_export(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            (
                r.action,
                r.subject,
                r.after
                    .map_or(Value::Null, |a| serde_json::from_str(&a).unwrap()),
            )
        })
        .collect()
}

#[tokio::test]
async fn jobs_enroll_nodes_with_single_use_keys_and_clean_up_failures() {
    let h = harness().await;
    let provider_id = provider(&h).await;
    let fake = Arc::new(Fake::default());
    let providers = FakeProviders(fake.clone());

    // Platform only: the tenant surface does not know the route.
    let (status, _) = call(
        &h.tenant,
        "GET",
        "/api/v1/platform/infrastructure/provisioning-jobs",
        &h.owner,
        None,
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    let (status, body) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/provisioning-jobs",
        &h.admin,
        Some(json!({"provider_id": provider_id, "role": "storage", "location": "local", "size": "small"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/provisioning-jobs",
        &h.admin,
        Some(json!({"provider_id": provider_id, "role": "gateway", "location": "local", "size": "small", "count": 21})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, jobs) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/provisioning-jobs",
        &h.admin,
        Some(json!({"provider_id": provider_id, "role": "gateway", "region": "lab", "location": "local", "size": "small", "count": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{jobs}");
    assert_eq!(jobs.as_array().unwrap().len(), 2);
    assert_eq!(jobs[0]["state"], "requested");
    assert!(
        jobs[0]["name"]
            .as_str()
            .unwrap()
            .starts_with("gateway-lab-")
    );

    // requested -> enrolling: one single-use key per job, the machine gets its bootstrap.
    provisioning::pass(&h.state, &providers).await.unwrap();
    let specs = fake.specs.lock().unwrap().clone();
    assert_eq!(specs.len(), 2);
    let bootstrap = specs[0].1.bootstrap.as_ref().unwrap();
    assert_eq!(bootstrap.image, "opngw/gateway:local");
    assert!(bootstrap.env["OPNGW_SETUP_KEY"].starts_with("opngw_setup_"));
    let config = &bootstrap.files[0].content;
    assert!(
        config.contains("endpoint = \"https://control:8444\""),
        "{config}"
    );
    assert!(config.contains(&format!("node_name = \"{}\"", specs[0].1.name)));
    assert_eq!(bootstrap.files[1].content, CA);
    // Docker gets no cloud-init.
    assert!(specs[0].1.user_data.is_none());
    let (_, keys) = call(&h.platform, "GET", "/api/v1/setup-keys", &h.admin, None).await;
    let keys = keys.as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .all(|k| k["max_uses"] == 1 && k["role"] == "gateway")
    );

    let (_, page) = call(
        &h.platform,
        "GET",
        "/api/v1/platform/infrastructure/provisioning-jobs?limit=1",
        &h.admin,
        None,
    )
    .await;
    assert_eq!(page["total"], 2);
    assert_eq!(page["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(page["jobs"][0]["state"], "enrolling");

    // enrolling -> ready once the node joined with the key and reported; the key is spent.
    let first = specs[0].0;
    let node = enroll(&h, &specs[0].1).await;
    assert!(
        h.store
            .join_node(
                &opngw_control::auth::hash_token(&bootstrap.env["OPNGW_SETUP_KEY"]),
                "again",
                &Token::generate().hash,
            )
            .await
            .unwrap()
            .is_none(),
        "a provisioning key is single-use"
    );
    provisioning::pass(&h.state, &providers).await.unwrap();
    let job = h.store.provisioning_job(first).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Ready);
    assert_eq!(job.node_id, Some(node));

    // A failing provider: the job fails, then cleanup revokes its key and it ends cleaned.
    fake.fail_create.store(true, Ordering::SeqCst);
    let (_, failing) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/provisioning-jobs",
        &h.admin,
        Some(json!({"provider_id": provider_id, "role": "edge", "location": "local", "size": "small"})),
    )
    .await;
    let failing: Uuid = failing[0]["id"].as_str().unwrap().parse().unwrap();
    provisioning::pass(&h.state, &providers).await.unwrap();
    let job = h.store.provisioning_job(failing).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Failed);
    assert!(job.error.as_deref().unwrap().contains("out of capacity"));
    provisioning::pass(&h.state, &providers).await.unwrap();
    let job = h.store.provisioning_job(failing).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Cleaned);
    let keys = h.store.setup_keys().await.unwrap();
    let key = keys
        .iter()
        .find(|k| Some(k.id) == job.setup_key_id)
        .unwrap();
    assert!(key.revoked_at.is_some());

    // Decommission: the ready node drains (unapproved), then machine and node are removed.
    let (status, drained) = call(
        &h.platform,
        "DELETE",
        &format!("/api/v1/platform/infrastructure/provisioning-jobs/{first}"),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{drained}");
    assert_eq!(drained["state"], "draining");
    assert!(!h.store.node(node).await.unwrap().unwrap().approved);
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!("/api/v1/platform/infrastructure/provisioning-jobs/{first}"),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Still within its drain period: nothing removed.
    provisioning::pass(&h.state, &providers).await.unwrap();
    assert!(fake.deleted.lock().unwrap().is_empty());
    let mut job = h.store.provisioning_job(first).await.unwrap().unwrap();
    job.drain_until = Some(clock::now() - time::Duration::seconds(1));
    assert!(
        h.store
            .save_provisioning_job(&job, JobState::Draining, None)
            .await
            .unwrap()
    );
    provisioning::pass(&h.state, &providers).await.unwrap();
    let job = h.store.provisioning_job(first).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Cleaned);
    assert_eq!(
        *fake.deleted.lock().unwrap(),
        [format!("m-{}", first.simple())]
    );
    assert!(h.store.node(node).await.unwrap().is_none());

    // Every provider call is audited, without the setup-key secret.
    let actions = audit_actions(&h).await;
    let calls: Vec<_> = actions
        .iter()
        .filter(|(action, ..)| action.starts_with("provider."))
        .collect();
    assert!(
        calls
            .iter()
            .any(|(a, s, after)| a == "provider.create_machine"
                && *s == format!("provisioning_job:{failing}")
                && after["outcome"] == "error")
    );
    assert!(
        calls
            .iter()
            .any(|(a, s, after)| a == "provider.delete_machine"
                && *s == format!("provisioning_job:{first}")
                && after["outcome"] == "ok")
    );
    assert!(actions.iter().any(|(a, ..)| a == "provisioning_job.ready"));
    let log = serde_json::to_string(&actions).unwrap();
    assert!(!log.contains(&bootstrap.env["OPNGW_SETUP_KEY"]));
}

fn machine(id: &str, owner: Uuid) -> Machine {
    Machine {
        id: id.into(),
        name: id.into(),
        location: "local".into(),
        size: "small".into(),
        status: MachineStatus::Running,
        public_ipv4: None,
        private_ipv4: None,
        labels: [("com.opngw.resource".to_owned(), owner.to_string())].into(),
    }
}

async fn pool_jobs(h: &Harness, pool: &str) -> Vec<opngw_control::store::ProvisioningJob> {
    let (jobs, _) = h.store.provisioning_jobs(0, 100).await.unwrap();
    jobs.into_iter()
        .filter(|job| job.pool_id.map(|id| id.to_string()).as_deref() == Some(pool))
        .collect()
}

#[tokio::test]
async fn pools_scale_with_drain_and_reconcile_machines() {
    let h = harness().await;
    let provider_id = provider(&h).await;
    let fake = Arc::new(Fake::default());
    let providers = FakeProviders(fake.clone());
    let pool_body = |desired: i64| {
        json!({
            "name": "gateways",
            "provider_id": provider_id,
            "role": "gateway",
            "region": "lab",
            "location": "local",
            "size": "small",
            "desired_count": desired,
            "drain_seconds": 0,
        })
    };
    let (status, pool) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/node-pools",
        &h.admin,
        Some(pool_body(2)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");
    let pool_id = pool["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/infrastructure/node-pools",
        &h.admin,
        Some(
            json!({"name": "too big", "provider_id": provider_id, "role": "edge",
            "location": "local", "size": "small", "desired_count": 51}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Scale up: the reconciler requests two jobs and the same pass creates their machines.
    provisioning::pass(&h.state, &providers).await.unwrap();
    let specs = fake.specs.lock().unwrap().clone();
    assert_eq!(specs.len(), 2);
    for (_, spec) in &specs {
        enroll(&h, spec).await;
    }
    provisioning::pass(&h.state, &providers).await.unwrap();
    let jobs = pool_jobs(&h, &pool_id).await;
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().all(|job| job.state == JobState::Ready));
    // Pool members are removed through the pool, and a pool with nodes cannot be deleted.
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!(
            "/api/v1/platform/infrastructure/provisioning-jobs/{}",
            jobs[0].id
        ),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!("/api/v1/platform/infrastructure/node-pools/{pool_id}"),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Scale down: the newest node drains (no drain period here) and is removed.
    let newest = jobs
        .iter()
        .max_by_key(|job| job.created_at)
        .unwrap()
        .clone();
    let oldest = jobs
        .iter()
        .min_by_key(|job| job.created_at)
        .unwrap()
        .clone();
    let (status, body) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/infrastructure/node-pools/{pool_id}"),
        &h.admin,
        Some(pool_body(1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    provisioning::pass(&h.state, &providers).await.unwrap();
    let job = h.store.provisioning_job(newest.id).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Cleaned);
    assert!(
        h.store
            .node(newest.node_id.unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        *fake.deleted.lock().unwrap(),
        [newest.machine_id.clone().unwrap()]
    );
    let actions = audit_actions(&h).await;
    assert!(actions.iter().any(|(a, s, _)| a == "node.drain"
        && *s == format!("node:{}", newest.node_id.unwrap())));

    // Actual vs. desired: a leftover machine of a cleaned job is deleted, an unknown one only
    // reported, and a ready job whose machine vanished fails and is replaced.
    let stranger = Uuid::now_v7();
    {
        let mut machines = fake.machines.lock().unwrap();
        machines.push(machine("leftover", newest.id));
        machines.push(machine("foreign", stranger));
        machines.retain(|m| Some(&m.id) != oldest.machine_id.as_ref());
    }
    provisioning::pass(&h.state, &providers).await.unwrap();
    let deleted = fake.deleted.lock().unwrap().clone();
    assert!(deleted.contains(&"leftover".to_owned()));
    assert!(!deleted.contains(&"foreign".to_owned()));
    let actions = audit_actions(&h).await;
    assert!(
        actions.iter().any(
            |(a, _, after)| a == "provider.orphan" && after["resource"] == stranger.to_string()
        )
    );
    let job = h.store.provisioning_job(oldest.id).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Cleaned);
    assert!(job.error.as_deref().unwrap().starts_with("machine_missing"));
    provisioning::pass(&h.state, &providers).await.unwrap();
    let active: Vec<_> = pool_jobs(&h, &pool_id)
        .await
        .into_iter()
        .filter(|job| job.state.active())
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].state, JobState::Enrolling);
    assert!(actions.iter().any(|(a, s, _)| a == "provider.list_machines"
        && *s == format!("infrastructure_provider:{provider_id}")));

    // Down to zero, then the empty pool can go.
    call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/infrastructure/node-pools/{pool_id}"),
        &h.admin,
        Some(pool_body(0)),
    )
    .await;
    provisioning::pass(&h.state, &providers).await.unwrap();
    provisioning::pass(&h.state, &providers).await.unwrap();
    assert!(
        pool_jobs(&h, &pool_id)
            .await
            .iter()
            .all(|job| job.state == JobState::Cleaned)
    );
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!("/api/v1/platform/infrastructure/node-pools/{pool_id}"),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
