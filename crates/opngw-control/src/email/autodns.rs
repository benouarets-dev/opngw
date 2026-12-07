//! Automatic DNS for sending domains (ADR-0108 §13): the plan's records created through a
//! tenant's DNS provider, opt-in per domain, previewed first, and rolled back by the ids opngw
//! tracked — never a record it did not create.
//!
//! [`RecordApi`] is the small provider-neutral contract this needs (M15's general record API does
//! not exist yet); [`ProviderRecords`] implements it with [`crate::dns::Provider`]'s
//! managed-record code for every provider that manages records (Cloudflare, Technitium, Hetzner).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::plan::{PlannedRecord, Purpose};
use crate::dns::{self, ExternalRecord, ManagedMutationError, PreviewAction};

/// A record opngw creates: the plan's name, type and content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub name: String,
    /// `TXT` or `MX`.
    pub kind: String,
    pub content: String,
    pub priority: Option<u16>,
}

impl From<&PlannedRecord> for Desired {
    fn from(r: &PlannedRecord) -> Self {
        Self {
            name: r.name.clone(),
            kind: r.kind.clone(),
            content: r.value.clone(),
            priority: r.priority,
        }
    }
}

/// The records of a DNS provider, as far as automatic DNS needs them: the provider-neutral
/// contract every adapter implements (Cloudflare, Technitium DNS Server and Hetzner DNS,
/// ADR-0108 §13, ADR-0116, ADR-0168). Provider specifics (zones, quoting, markers in comments)
/// stay behind it.
#[async_trait]
pub trait RecordApi: Send + Sync {
    /// Every record at exactly `name`.
    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String>;
    /// Creates `record` marked with `operation` (a retry finds the marked record instead of
    /// creating a second one); the zone and record ids.
    async fn create(&self, record: &Desired, operation: Uuid) -> Result<(String, String), String>;
    /// Changes the content of the record `record_id` from `record.content` to `content`, after
    /// re-checking its zone, marker, type and old content.
    async fn update(
        &self,
        record: &Desired,
        content: &str,
        operation: Uuid,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), ManagedMutationError>;
    /// Deletes the record `record_id` after re-checking its zone, marker, type and content.
    async fn delete(
        &self,
        record: &Desired,
        operation: Uuid,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), ManagedMutationError>;
}

/// [`RecordApi`] through a DNS provider that manages records (Cloudflare, Technitium or Hetzner).
#[derive(Debug, Clone)]
pub struct ProviderRecords {
    pub provider: dns::Provider,
    pub client: dns::Client,
}

#[async_trait]
impl RecordApi for ProviderRecords {
    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
        self.provider.records_at(&self.client, name).await
    }

    async fn create(&self, record: &Desired, operation: Uuid) -> Result<(String, String), String> {
        self.provider
            .ensure_managed_record_with_priority(
                &self.client,
                &record.name,
                &record.kind,
                &record.content,
                record.priority,
                operation,
            )
            .await
    }

    async fn update(
        &self,
        record: &Desired,
        content: &str,
        operation: Uuid,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), ManagedMutationError> {
        self.provider
            .mutate_managed_record(
                &self.client,
                &record.name,
                &record.kind,
                &record.content,
                Some(content),
                operation,
                zone_id,
                record_id,
            )
            .await
    }

    async fn delete(
        &self,
        record: &Desired,
        operation: Uuid,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), ManagedMutationError> {
        self.provider
            .mutate_managed_record(
                &self.client,
                &record.name,
                &record.kind,
                &record.content,
                None,
                operation,
                zone_id,
                record_id,
            )
            .await
    }
}

/// A record automatic DNS created (or is creating) and tracks, stored with the domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tracked {
    pub purpose: Purpose,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// The marker of the record at the provider (`opngw-managed:<operation id>`).
    pub operation_id: Uuid,
    /// Set once the provider created it; a pending entry is completed by the next apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
}

impl Tracked {
    fn desired(&self) -> Desired {
        Desired {
            name: self.name.clone(),
            kind: self.kind.clone(),
            content: self.value.clone(),
            priority: self.priority,
        }
    }

    fn same_place(&self, r: &PlannedRecord) -> bool {
        self.purpose == r.purpose && self.kind == r.kind && self.name == r.name
    }

    fn matches(&self, r: &PlannedRecord) -> bool {
        self.purpose == r.purpose
            && self.kind == r.kind
            && self.name == r.name
            && self.value == r.value
    }
}

/// The tracked records stored with a domain.
#[must_use]
pub fn tracked(stored: Option<&serde_json::Value>) -> Vec<Tracked> {
    stored
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

/// Gives the plan's records the provider ids opngw tracks for them ([`PlannedRecord::managed_id`]).
pub fn mark_managed(records: &mut [PlannedRecord], tracked: &[Tracked]) {
    for record in records {
        record.managed_id = tracked
            .iter()
            .find(|t| t.matches(record))
            .and_then(|t| t.record_id.clone());
    }
}

/// What automatic DNS would do with one planned record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// Nothing of this type at the name: opngw creates it.
    Create,
    /// The same record is there already: nothing to do.
    Exists,
    /// opngw created it and tracks its id.
    Managed,
    /// opngw created it, and the plan's value changed (e.g. the relay's SPF): updated through its
    /// tracked id.
    Update,
    /// Other content of this type (e.g. a foreign SPF record), a CNAME or NS at the name: left
    /// alone and reported; it needs a manual decision.
    Conflict,
}

/// One planned record and what automatic DNS does with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Change {
    pub purpose: Purpose,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    pub required: bool,
    pub action: ChangeAction,
    /// Why, for people (never the values of foreign records).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn change(r: &PlannedRecord, action: ChangeAction, detail: Option<String>) -> Change {
    Change {
        purpose: r.purpose,
        kind: r.kind.clone(),
        name: r.name.clone(),
        value: r.value.clone(),
        priority: r.priority,
        required: r.required,
        action,
        detail,
    }
}

/// Compares every planned record with the provider's records at its exact name. Reads only.
///
/// # Errors
///
/// Returns the provider's error.
pub async fn preview(
    api: &dyn RecordApi,
    plan: &[PlannedRecord],
    tracked: &[Tracked],
) -> Result<Vec<Change>, String> {
    let mut out = Vec::with_capacity(plan.len());
    for record in plan {
        if tracked
            .iter()
            .any(|t| t.matches(record) && t.record_id.is_some())
        {
            out.push(change(record, ChangeAction::Managed, None));
            continue;
        }
        if tracked
            .iter()
            .any(|t| t.same_place(record) && t.record_id.is_some())
        {
            out.push(change(record, ChangeAction::Update, None));
            continue;
        }
        let existing = api.records_at(&record.name).await?;
        let action = dns::preview_action(&record.kind, &record.value, &existing);
        out.push(match action {
            PreviewAction::Create => change(record, ChangeAction::Create, None),
            PreviewAction::Exists => change(record, ChangeAction::Exists, None),
            PreviewAction::Conflict => {
                let kinds: std::collections::BTreeSet<&str> =
                    existing.iter().map(|r| r.kind.as_str()).collect();
                change(
                    record,
                    ChangeAction::Conflict,
                    Some(format!(
                        "{} has other {} records; opngw does not change them",
                        record.name,
                        kinds.into_iter().collect::<Vec<_>>().join("/")
                    )),
                )
            }
        });
    }
    Ok(out)
}

/// The records to create now: pending tracked entries are kept with their operation ids, new
/// ones get one. Store the result before calling [`create_pending`].
#[must_use]
pub fn plan_creates(
    changes: &[Change],
    plan: &[PlannedRecord],
    tracked: &[Tracked],
) -> Vec<Tracked> {
    let mut out: Vec<Tracked> = tracked.to_vec();
    for (c, r) in changes.iter().zip(plan) {
        if c.action != ChangeAction::Create {
            continue;
        }
        if out.iter().any(|t| t.matches(r)) {
            continue;
        }
        out.push(Tracked {
            purpose: r.purpose,
            kind: r.kind.clone(),
            name: r.name.clone(),
            value: r.value.clone(),
            priority: r.priority,
            operation_id: Uuid::now_v7(),
            zone_id: None,
            record_id: None,
        });
    }
    out
}

/// Creates every pending tracked record; the errors per name.
pub async fn create_pending(api: &dyn RecordApi, tracked: &mut [Tracked]) -> Vec<(String, String)> {
    let mut errors = Vec::new();
    for t in tracked.iter_mut().filter(|t| t.record_id.is_none()) {
        match api.create(&t.desired(), t.operation_id).await {
            Ok((zone, id)) => {
                t.zone_id = Some(zone);
                t.record_id = Some(id);
            }
            Err(error) => errors.push((t.name.clone(), error)),
        }
    }
    errors
}

/// Updates tracked records whose planned value changed; the errors per name.
pub async fn update_changed(
    api: &dyn RecordApi,
    plan: &[PlannedRecord],
    tracked: &mut [Tracked],
) -> Vec<(String, String)> {
    let mut errors = Vec::new();
    for t in tracked.iter_mut() {
        let (Some(zone), Some(id)) = (t.zone_id.clone(), t.record_id.clone()) else {
            continue;
        };
        let Some(planned) = plan.iter().find(|r| t.same_place(r) && r.value != t.value) else {
            continue;
        };
        match api
            .update(&t.desired(), &planned.value, t.operation_id, &zone, &id)
            .await
        {
            Ok(()) => planned.value.clone_into(&mut t.value),
            Err(ManagedMutationError::Conflict) => errors.push((
                t.name.clone(),
                "the record was changed outside opngw; it was left as it is".into(),
            )),
            Err(ManagedMutationError::Unavailable) => {
                errors.push((t.name.clone(), "the DNS provider was not reachable".into()));
            }
        }
    }
    errors
}

/// Deletes every tracked record; what stays tracked (conflicts, unreachable provider) and why.
pub async fn rollback(
    api: &dyn RecordApi,
    tracked: Vec<Tracked>,
) -> (Vec<Tracked>, Vec<(String, String)>) {
    let mut kept = Vec::new();
    let mut errors = Vec::new();
    for t in tracked {
        let (Some(zone), Some(id)) = (t.zone_id.clone(), t.record_id.clone()) else {
            // Never created (or unknown whether): a create may still find it by its marker.
            match api.records_at(&t.name).await {
                Ok(records)
                    if !records.iter().any(|r| {
                        r.comment.as_deref() == Some(&format!("opngw-managed:{}", t.operation_id))
                    }) => {}
                _ => {
                    errors.push((
                        t.name.clone(),
                        "a pending record may exist; apply again first".into(),
                    ));
                    kept.push(t);
                }
            }
            continue;
        };
        match api.delete(&t.desired(), t.operation_id, &zone, &id).await {
            Ok(()) => {}
            Err(ManagedMutationError::Conflict) => {
                errors.push((
                    t.name.clone(),
                    "the record was changed outside opngw; it was left as it is".into(),
                ));
                kept.push(t);
            }
            Err(ManagedMutationError::Unavailable) => {
                errors.push((t.name.clone(), "the DNS provider was not reachable".into()));
                kept.push(t);
            }
        }
    }
    (kept, errors)
}

#[cfg(test)]
pub mod fake {
    //! An in-memory provider for tests.

    use std::sync::Mutex;

    use super::*;

    /// Records by id: `(name, record)`.
    #[derive(Debug, Default)]
    pub struct Fake {
        pub records: Mutex<Vec<(String, ExternalRecord)>>,
    }

    impl Fake {
        /// A foreign record.
        ///
        /// # Panics
        ///
        /// On a poisoned lock.
        pub fn add(&self, name: &str, kind: &str, content: &str) {
            let mut records = self.records.lock().unwrap();
            let id = format!("foreign{}", records.len());
            records.push((
                name.into(),
                ExternalRecord {
                    id: Some(id),
                    kind: kind.into(),
                    content: content.into(),
                    comment: None,
                    priority: None,
                },
            ));
        }
    }

    #[async_trait]
    impl RecordApi for Fake {
        async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, r)| r.clone())
                .collect())
        }

        async fn create(
            &self,
            record: &Desired,
            operation: Uuid,
        ) -> Result<(String, String), String> {
            let marker = format!("opngw-managed:{operation}");
            let mut records = self.records.lock().unwrap();
            if let Some((_, r)) = records
                .iter()
                .find(|(_, r)| r.comment.as_deref() == Some(&marker))
            {
                return Ok(("zone".into(), r.id.clone().unwrap()));
            }
            let id = format!("rec{}", records.len());
            records.push((
                record.name.clone(),
                ExternalRecord {
                    id: Some(id.clone()),
                    kind: record.kind.clone(),
                    content: record.content.clone(),
                    comment: Some(marker),
                    priority: None,
                },
            ));
            Ok(("zone".into(), id))
        }

        async fn update(
            &self,
            record: &Desired,
            content: &str,
            operation: Uuid,
            _zone_id: &str,
            record_id: &str,
        ) -> Result<(), ManagedMutationError> {
            let mut records = self.records.lock().unwrap();
            let Some((_, r)) = records
                .iter_mut()
                .find(|(_, r)| r.id.as_deref() == Some(record_id))
            else {
                return Err(ManagedMutationError::Conflict);
            };
            if r.comment.as_deref() != Some(&format!("opngw-managed:{operation}"))
                || r.content != record.content
            {
                return Err(ManagedMutationError::Conflict);
            }
            content.clone_into(&mut r.content);
            Ok(())
        }

        async fn delete(
            &self,
            record: &Desired,
            operation: Uuid,
            _zone_id: &str,
            record_id: &str,
        ) -> Result<(), ManagedMutationError> {
            let mut records = self.records.lock().unwrap();
            let Some(at) = records
                .iter()
                .position(|(_, r)| r.id.as_deref() == Some(record_id))
            else {
                return Ok(());
            };
            let r = &records[at].1;
            if r.comment.as_deref() != Some(&format!("opngw-managed:{operation}"))
                || r.content != record.content
            {
                return Err(ManagedMutationError::Conflict);
            }
            records.remove(at);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::*;
    use crate::email::plan::RecordStatus;

    fn planned(purpose: Purpose, kind: &str, name: &str, value: &str) -> PlannedRecord {
        PlannedRecord {
            purpose,
            kind: kind.into(),
            name: name.into(),
            value: value.into(),
            priority: (kind == "MX").then_some(10),
            required: true,
            status: RecordStatus::Unchecked,
            detail: None,
            managed_id: None,
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn only_new_records_are_created_and_only_tracked_ones_removed() {
        let api = Fake::default();
        // A Microsoft 365 zone: its SPF at the apex, a foreign SPF at our return path name.
        api.add(
            "example.com",
            "TXT",
            "v=spf1 include:spf.protection.outlook.com -all",
        );
        api.add(
            "opngw-bounce.example.com",
            "TXT",
            "v=spf1 include:other.example -all",
        );
        api.add("_dmarc.example.com", "TXT", "v=DMARC1; p=none");
        let plan = vec![
            planned(
                Purpose::Dkim,
                "TXT",
                "opngw1a2b._domainkey.example.com",
                "v=DKIM1; k=rsa; p=AAA",
            ),
            planned(
                Purpose::ReturnPathSpf,
                "TXT",
                "opngw-bounce.example.com",
                "v=spf1 include:relay.example -all",
            ),
            planned(
                Purpose::Dmarc,
                "TXT",
                "_dmarc.example.com",
                "v=DMARC1; p=none",
            ),
            planned(
                Purpose::ReturnPathMx,
                "MX",
                "opngw-bounce.example.com",
                "mx.relay.example",
            ),
        ];
        let changes = preview(&api, &plan, &[]).await.unwrap();
        let actions: Vec<ChangeAction> = changes.iter().map(|c| c.action).collect();
        assert_eq!(
            actions,
            [
                ChangeAction::Create,
                ChangeAction::Conflict,
                ChangeAction::Exists,
                ChangeAction::Create
            ]
        );
        let mut tracked = plan_creates(&changes, &plan, &[]);
        assert_eq!(tracked.len(), 2);
        assert_eq!(create_pending(&api, &mut tracked).await, vec![]);
        // A retry with the same operation ids does not create copies.
        let mut again: Vec<Tracked> = tracked
            .iter()
            .cloned()
            .map(|mut t| {
                t.record_id = None;
                t
            })
            .collect();
        assert_eq!(create_pending(&api, &mut again).await, vec![]);
        assert_eq!(api.records.lock().unwrap().len(), 5);
        let mut marked = plan.clone();
        mark_managed(&mut marked, &tracked);
        assert!(super::super::plan::changeable(&marked[0]));
        assert!(
            !super::super::plan::changeable(&marked[1]),
            "foreign SPF is never ours"
        );
        let changes = preview(&api, &plan, &tracked).await.unwrap();
        assert_eq!(changes[0].action, ChangeAction::Managed);
        // The relay changed: the tracked MX follows the plan through its id.
        let mut moved = plan.clone();
        moved[3].value = "mx2.relay.example".into();
        let changes = preview(&api, &moved, &tracked).await.unwrap();
        assert_eq!(changes[3].action, ChangeAction::Update);
        assert_eq!(update_changed(&api, &moved, &mut tracked).await, vec![]);
        assert!(
            api.records
                .lock()
                .unwrap()
                .iter()
                .any(|(_, r)| r.content == "mx2.relay.example")
        );

        // Someone edits one of ours: rollback keeps it and reports it; the rest goes.
        {
            let mut records = api.records.lock().unwrap();
            let edited = records
                .iter_mut()
                .find(|(n, r)| n == "opngw1a2b._domainkey.example.com" && r.comment.is_some())
                .unwrap();
            edited.1.content = "v=DKIM1; p=CHANGED".into();
        }
        let (kept, errors) = rollback(&api, tracked).await;
        assert_eq!(kept.len(), 1);
        assert!(errors[0].1.contains("changed outside opngw"));
        let records = api.records.lock().unwrap();
        assert_eq!(
            records.len(),
            4,
            "the foreign records and the edited one stay"
        );
        assert!(records.iter().all(|(_, r)| r.kind != "MX"));
    }
}
