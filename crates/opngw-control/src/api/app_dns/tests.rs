//! The deployment DNS sync against an in-memory record provider that counts its writes
//! (ADR-0168 §3).
#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use uuid::Uuid;

use super::{Ctx, Opened, Providers, Target, Want, overall, plan, purpose, reconcile};
use crate::audit::AuditEntry;
use crate::clock;
use crate::dns::{ExternalRecord, ManagedMutationError, PreviewAction, RecordProvider};
use crate::domain::{Organization, Tenant, User};
use crate::store::{
    AcmeStore, Application, ApplicationStore, AuditFilter, AuditScope, Bootstrap, DnsBindingStore,
    DnsProviderRecord, DnsRecordStatus, SqliteStore, Store, StoredPasskey,
};

const TOKEN: &str = "mock-provider-secret-token";

#[derive(Default)]
struct Inner {
    /// `(name, record)`.
    records: Mutex<Vec<(String, ExternalRecord)>>,
    writes: AtomicUsize,
    next: AtomicUsize,
    down: AtomicBool,
}

/// A record provider in memory: one zone, records with comments like the real adapters.
#[derive(Clone, Default)]
struct Mock(Arc<Inner>);

impl Mock {
    fn writes(&self) -> usize {
        self.0.writes.load(Ordering::SeqCst)
    }

    fn seed(&self, name: &str, kind: &str, content: &str) {
        self.0.records.lock().unwrap().push((
            name.into(),
            ExternalRecord {
                id: Some(format!("foreign-{name}-{kind}")),
                kind: kind.into(),
                content: content.into(),
                comment: None,
                priority: None,
            },
        ));
    }

    fn at(&self, name: &str) -> Vec<ExternalRecord> {
        self.0
            .records
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, r)| r.clone())
            .collect()
    }

    /// Changes a record's value outside opngw.
    fn edit(&self, name: &str, content: &str) {
        for (n, record) in self.0.records.lock().unwrap().iter_mut() {
            if n == name {
                record.content = content.into();
            }
        }
    }
}

#[async_trait::async_trait]
impl RecordProvider for Mock {
    async fn zone_for_name(&self, _name: &str) -> Result<String, String> {
        Ok("zone-1".into())
    }

    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
        if self.0.down.load(Ordering::SeqCst) {
            return Err(format!("https://dns.invalid/zones: timeout ({TOKEN})"));
        }
        Ok(self.at(name))
    }

    async fn ensure_managed_record(
        &self,
        name: &str,
        kind: &str,
        content: &str,
        _priority: Option<u16>,
        operation_id: Uuid,
        _sets: bool,
    ) -> Result<(String, String), String> {
        if self.0.down.load(Ordering::SeqCst) {
            return Err("down".into());
        }
        let marker = format!("opngw-managed:{operation_id}");
        let mut records = self.0.records.lock().unwrap();
        if let Some((_, existing)) = records
            .iter()
            .find(|(_, r)| r.comment.as_deref() == Some(marker.as_str()))
        {
            return Ok(("zone-1".into(), existing.id.clone().unwrap_or_default()));
        }
        let here: Vec<ExternalRecord> = records
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, r)| r.clone())
            .collect();
        if crate::dns::preview_action(kind, content, &here) != PreviewAction::Create {
            return Err("the name is taken".into());
        }
        self.0.writes.fetch_add(1, Ordering::SeqCst);
        let id = format!("r{}", self.0.next.fetch_add(1, Ordering::SeqCst));
        records.push((
            name.into(),
            ExternalRecord {
                id: Some(id.clone()),
                kind: kind.into(),
                content: content.into(),
                comment: Some(marker),
                priority: None,
            },
        ));
        Ok(("zone-1".into(), id))
    }

    async fn mutate_managed_record(
        &self,
        _name: &str,
        kind: &str,
        old_content: &str,
        desired: Option<&str>,
        operation_id: Uuid,
        _zone_id: &str,
        record_id: &str,
        _sets: bool,
    ) -> Result<(), ManagedMutationError> {
        if self.0.down.load(Ordering::SeqCst) {
            return Err(ManagedMutationError::Unavailable);
        }
        let marker = format!("opngw-managed:{operation_id}");
        let mut records = self.0.records.lock().unwrap();
        let Some(index) = records
            .iter()
            .position(|(_, r)| r.id.as_deref() == Some(record_id))
        else {
            return Err(ManagedMutationError::Conflict);
        };
        let record = &records[index].1;
        if record.comment.as_deref() != Some(marker.as_str())
            || record.kind != kind
            || record.content != old_content
        {
            return Err(ManagedMutationError::Conflict);
        }
        self.0.writes.fetch_add(1, Ordering::SeqCst);
        match desired {
            Some(content) => records[index].1.content = content.into(),
            None => {
                records.remove(index);
            }
        }
        Ok(())
    }

    async fn present(&self, _fqdn: &str, _value: &str) -> Result<String, String> {
        Err("not used".into())
    }

    async fn cleanup(&self, _fqdn: &str, _value: &str, _record: &str) -> Result<(), String> {
        Err("not used".into())
    }
}

struct Fixture {
    store: SqliteStore,
    org: Uuid,
    tenant: Uuid,
    provider: Uuid,
    application: Uuid,
}

async fn fixture() -> Fixture {
    let store = SqliteStore::open_for_tests().await.unwrap();
    let now = clock::now();
    let user = User {
        id: Uuid::now_v7(),
        email: "op@example.com".into(),
        display_name: "Operator".into(),
        super_admin: false,
        platform_admin: false,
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
        region: None,
        created_at: now,
    };
    let (org_id, tenant_id, user_id) = (org.id, tenant.id, user.id);
    store
        .bootstrap(&Bootstrap {
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id,
                name: "test".into(),
                credential_id: "cred-test".into(),
                credential: "{}".into(),
                created_at: now,
                last_used_at: None,
            },
            user,
            organization: org,
            tenant,
        })
        .await
        .unwrap();
    let provider = Uuid::now_v7();
    store
        .create_dns_provider(
            &DnsProviderRecord {
                id: provider,
                tenant_id,
                name: "cf".into(),
                kind: "cloudflare".into(),
                settings: json!({ "propagation_seconds": 30 }),
                // Never opened: the tests hand the sync a mock adapter.
                sealed_secret: vec![0u8; 8],
                created_at: now,
            },
            AuditEntry::new(Some(user_id), "dns_provider.create", "test"),
        )
        .await
        .unwrap();
    let application = Uuid::now_v7();
    store
        .create_application(
            &Application {
                id: application,
                tenant_id,
                name: "shop".into(),
                manifest: "version: 1\nname: shop\n".into(),
                created_at: now,
                updated_at: now,
            },
            AuditEntry::new(Some(user_id), "application.create", "test"),
        )
        .await
        .unwrap();
    Fixture {
        store,
        org: org_id,
        tenant: tenant_id,
        provider,
        application,
    }
}

fn cname() -> Target {
    Target {
        cname: Some("gateways.example.net".into()),
        ..Target::default()
    }
}

fn hosts(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn wanted(names: &[&str]) -> Vec<Want> {
    let (wanted, others) = plan(&hosts(names), "example.com", &cname(), &|_| Ok(()));
    assert!(others.is_empty(), "{others:?}");
    wanted
}

/// One sync of the production environment through the mock.
async fn sync(f: &Fixture, mock: &Mock, wanted: &[Want]) -> Vec<DnsRecordStatus> {
    let managed = f.store.managed_dns_records(f.tenant).await.unwrap();
    let mut providers: Providers<'_> = HashMap::new();
    providers.insert(
        f.provider,
        Ok(Opened {
            name: "cf".into(),
            api: Box::new(mock.clone()),
        }),
    );
    let ctx = Ctx {
        acme: &f.store,
        org: f.org,
        tenant: f.tenant,
        actor: None,
        purpose: purpose(f.application, "production"),
        zone: Some("example.com".into()),
    };
    reconcile(&ctx, Some(f.provider), wanted, &providers, &managed)
        .await
        .unwrap()
}

fn actions(records: &[DnsRecordStatus]) -> Vec<(String, String, String)> {
    let mut out: Vec<_> = records
        .iter()
        .map(|r| (r.name.clone(), r.kind.clone(), r.action.clone()))
        .collect();
    out.sort();
    out
}

fn row(name: &str, kind: &str, action: &str) -> (String, String, String) {
    (name.into(), kind.into(), action.into())
}

async fn audit_actions(f: &Fixture, action: &str) -> Vec<String> {
    f.store
        .audit_records(
            AuditScope::Tenant(f.tenant),
            0,
            500,
            &AuditFilter::default(),
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == action)
        .map(|entry| serde_json::to_string(&entry).unwrap())
        .collect()
}

#[test]
fn plan_publishes_owned_hosts_in_the_zone_only() {
    let owns = |host: &str| {
        if host == "foreign.example.com" {
            Err("foreign.example.com belongs to another tenant (route foreign.example.com)".into())
        } else {
            Ok(())
        }
    };
    let (wanted, others) = plan(
        &hosts(&[
            "Shop.Example.com.",
            "shop.example.com",
            "example.com",
            "other.org",
            "*.example.com",
            "foreign.example.com",
        ]),
        "example.com",
        &cname(),
        &owns,
    );
    assert_eq!(
        wanted,
        vec![Want {
            name: "shop.example.com".into(),
            kind: "CNAME",
            content: "gateways.example.net".into(),
        }]
    );
    assert_eq!(
        actions(&others),
        vec![
            row("*.example.com", "", "skipped"),
            // A CNAME cannot sit at the apex: addresses are needed there.
            row("example.com", "CNAME", "conflict"),
            row("foreign.example.com", "", "conflict"),
            row("other.org", "", "conflict"),
        ]
    );
    assert_eq!(overall(&others), "conflict");

    // With addresses: A and AAAA at the apex, the CNAME elsewhere.
    let both = Target {
        cname: Some("gateways.example.net".into()),
        v4: Some("192.0.2.10".parse().unwrap()),
        v6: Some("2001:db8::10".parse().unwrap()),
    };
    let (wanted, others) = plan(
        &hosts(&["example.com", "www.example.com"]),
        "example.com",
        &both,
        &|_| Ok(()),
    );
    assert_eq!(others, Vec::new());
    let kinds: Vec<(&str, &str)> = wanted.iter().map(|w| (w.name.as_str(), w.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("example.com", "A"),
            ("example.com", "AAAA"),
            ("www.example.com", "CNAME")
        ]
    );
    // Only addresses: A/AAAA for every host.
    let addresses = Target {
        v4: Some("192.0.2.10".parse().unwrap()),
        ..Target::default()
    };
    let (wanted, _) = plan(
        &hosts(&["www.example.com"]),
        "example.com",
        &addresses,
        &|_| Ok(()),
    );
    assert_eq!(wanted[0].kind, "A");
    assert_eq!(wanted[0].content, "192.0.2.10");
}

#[tokio::test]
async fn sync_creates_and_a_redeploy_with_unchanged_hosts_writes_nothing() {
    let f = fixture().await;
    let mock = Mock::default();
    let want = wanted(&["shop.example.com", "api.example.com"]);
    let first = sync(&f, &mock, &want).await;
    assert_eq!(
        actions(&first),
        vec![
            row("api.example.com", "CNAME", "create"),
            row("shop.example.com", "CNAME", "create"),
        ]
    );
    assert_eq!(overall(&first), "synced");
    assert_eq!(mock.writes(), 2);
    let owned = f.store.managed_dns_records(f.tenant).await.unwrap();
    assert_eq!(owned.len(), 2);
    assert!(owned.iter().all(|r| r.state == "active"
        && r.purpose.as_deref() == Some(purpose(f.application, "production").as_str())));

    // The redeploy: compared first, nothing written.
    let again = sync(&f, &mock, &want).await;
    assert_eq!(
        actions(&again),
        vec![
            row("api.example.com", "CNAME", "unchanged"),
            row("shop.example.com", "CNAME", "unchanged"),
        ]
    );
    assert_eq!(mock.writes(), 2);

    // Every write is audited with provider, zone, name and type, never the secret.
    let writes = audit_actions(&f, "dns.record.write").await;
    assert_eq!(writes.len(), 2);
    assert!(writes.iter().all(|w| w.contains("\"zone\":\"example.com\"")
        && w.contains("\"provider\":\"cf\"")
        && w.contains("\"type\":\"CNAME\"")
        && !w.contains(TOKEN)));
}

#[tokio::test]
async fn removed_hosts_lose_only_the_records_opngw_owns() {
    let f = fixture().await;
    let mock = Mock::default();
    mock.seed("manual.example.com", "A", "192.0.2.99");
    sync(&f, &mock, &wanted(&["shop.example.com", "api.example.com"])).await;
    assert_eq!(mock.writes(), 2);

    // api leaves the environment: its record goes, the hand-made one stays.
    let after = sync(&f, &mock, &wanted(&["shop.example.com"])).await;
    assert_eq!(
        actions(&after),
        vec![
            row("api.example.com", "CNAME", "delete"),
            row("shop.example.com", "CNAME", "unchanged"),
        ]
    );
    assert_eq!(mock.writes(), 3);
    assert_eq!(mock.at("api.example.com"), Vec::new());
    assert_eq!(mock.at("manual.example.com").len(), 1);
    assert_eq!(audit_actions(&f, "dns.record.delete").await.len(), 1);

    // A record edited outside opngw is not deleted when the binding goes away.
    mock.edit("shop.example.com", "elsewhere.example.net");
    let unbound = sync(&f, &mock, &[]).await;
    assert_eq!(
        actions(&unbound),
        vec![row("shop.example.com", "CNAME", "conflict")]
    );
    assert_eq!(overall(&unbound), "conflict");
    assert_eq!(mock.writes(), 3);
    assert_eq!(mock.at("shop.example.com").len(), 1);
}

#[tokio::test]
async fn an_unowned_record_in_the_way_is_a_conflict_and_never_written() {
    let f = fixture().await;
    let mock = Mock::default();
    mock.seed("taken.example.com", "A", "192.0.2.1");
    let records = sync(&f, &mock, &wanted(&["taken.example.com"])).await;
    assert_eq!(
        actions(&records),
        vec![row("taken.example.com", "CNAME", "conflict")]
    );
    assert_eq!(overall(&records), "conflict");
    assert_eq!(mock.writes(), 0);
    assert!(
        f.store
            .managed_dns_records(f.tenant)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn provider_errors_become_the_status_and_the_next_sync_recovers() {
    let f = fixture().await;
    let mock = Mock::default();
    mock.0.down.store(true, Ordering::SeqCst);
    // The sync itself succeeds: the failure is the DNS status, not an error of the deployment.
    let records = sync(&f, &mock, &wanted(&["shop.example.com"])).await;
    assert_eq!(
        actions(&records),
        vec![row("shop.example.com", "CNAME", "error")]
    );
    assert_eq!(overall(&records), "error");
    assert!(
        records
            .iter()
            .all(|r| !r.detail.as_deref().unwrap_or_default().contains(TOKEN))
    );
    assert_eq!(mock.writes(), 0);

    mock.0.down.store(false, Ordering::SeqCst);
    let records = sync(&f, &mock, &wanted(&["shop.example.com"])).await;
    assert_eq!(
        actions(&records),
        vec![row("shop.example.com", "CNAME", "create")]
    );
    assert_eq!(mock.writes(), 1);
}

#[tokio::test]
async fn an_interrupted_create_is_finished_without_a_second_record() {
    let f = fixture().await;
    let mock = Mock::default();
    let want = wanted(&["shop.example.com"]);
    // The provider wrote the record, then the answer got lost: the intent stays pending.
    let reserved = f
        .store
        .reserve_managed_dns_record(
            &crate::store::ManagedDnsRecord {
                id: Uuid::now_v7(),
                tenant_id: f.tenant,
                dns_provider_id: f.provider,
                name: "shop.example.com".into(),
                kind: "CNAME".into(),
                content: "gateways.example.net".into(),
                state: "pending".into(),
                remote_zone_id: None,
                remote_record_id: None,
                pending_action: None,
                pending_content: None,
                created_at: clock::now(),
                purpose: Some(purpose(f.application, "production")),
            },
            AuditEntry::new(None, "managed_dns.reserve", "test"),
        )
        .await
        .unwrap();
    mock.ensure_managed_record(
        "shop.example.com",
        "CNAME",
        "gateways.example.net",
        None,
        reserved.id,
        false,
    )
    .await
    .unwrap();
    assert_eq!(mock.writes(), 1);
    let records = sync(&f, &mock, &want).await;
    assert_eq!(
        actions(&records),
        vec![row("shop.example.com", "CNAME", "create")]
    );
    assert_eq!(mock.writes(), 1);
    assert_eq!(mock.at("shop.example.com").len(), 1);
    let owned = f.store.managed_dns_records(f.tenant).await.unwrap();
    assert_eq!(owned[0].state, "active");
}

#[tokio::test]
async fn bindings_are_stored_per_environment_and_audited_on_change() {
    let f = fixture().await;
    let set = |zone: &'static str, source: &'static str| {
        let store = &f.store;
        let (app, provider, tenant) = (f.application, f.provider, f.tenant);
        async move {
            store
                .set_dns_binding(
                    app,
                    "production",
                    Some((provider, zone, source)),
                    AuditEntry::new(None, "application.dns_binding.set", "test").tenant(tenant),
                )
                .await
                .unwrap()
        }
    };
    assert!(set("example.com", "api").await);
    assert!(!set("example.com", "api").await, "unchanged");
    assert!(set("example.com", "manifest").await, "the source counts");
    let binding = f
        .store
        .dns_binding(f.application, "production")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            binding.dns_provider_id,
            binding.zone.as_str(),
            binding.source.as_str()
        ),
        (f.provider, "example.com", "manifest")
    );
    assert_eq!(
        audit_actions(&f, "application.dns_binding.set").await.len(),
        2
    );
    // A bound provider is not deleted from under the environment.
    assert!(
        f.store
            .delete_dns_provider(
                f.tenant,
                f.provider,
                AuditEntry::new(None, "dns_provider.delete", "test")
            )
            .await
            .is_err()
    );
    assert!(
        f.store
            .set_dns_binding(
                f.application,
                "production",
                None,
                AuditEntry::new(None, "application.dns_binding.delete", "test").tenant(f.tenant),
            )
            .await
            .unwrap()
    );
    assert_eq!(
        f.store.dns_bindings(f.application).await.unwrap(),
        Vec::new()
    );
}
