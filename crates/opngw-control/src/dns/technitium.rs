//! Technitium DNS Server (ADR-0116): the second adapter of the provider-neutral record contract
//! next to Cloudflare.
//!
//! Every call is a `POST /api/…` with a form body that carries the API token (`token=`), so the
//! token never appears in a URL. Technitium answers HTTP 200 with `{"status": "ok" | "error" |
//! "invalid-token", …}`.
//!
//! Technitium records have no IDs. opngw writes `opngw-managed:<operation id>` into a record's
//! `comments` (the marker the Cloudflare adapter writes into `comment`) and derives a stable
//! record ID from it: `<TYPE>-<operation id>`. The zone ID is the zone's name. An update or delete
//! re-reads the records at the name, finds the record by that ID, re-checks its marker, type and
//! old value, and then addresses it by name, type and its exact current value – the identity
//! Technitium's API uses – so it never touches another value of the same record set.

use serde_json::Value;
use uuid::Uuid;

use super::{
    Client, ExternalRecord, ManagedMutationError, PreviewAction, RecordProvider, preview_action_in,
    rdata, split_mx,
};

/// TTL of the records opngw creates (the Cloudflare adapter uses the same).
const TTL: &str = "60";
pub(super) const MARKER: &str = "opngw-managed:";

/// One record as Technitium returns it, with what an update or delete has to send back.
#[derive(Debug, Clone)]
struct Raw {
    kind: String,
    /// Comparable content: the address, target, joined TXT text or MX exchange.
    content: String,
    /// The value as Technitium identifies it (`text` of a TXT record may differ from the joined
    /// character-strings when it was split).
    value: String,
    comment: Option<String>,
    preference: Option<u16>,
    ttl: u64,
}

impl Raw {
    fn id(&self) -> Option<String> {
        record_id(&self.kind, self.comment.as_deref()?)
    }

    fn external(&self) -> ExternalRecord {
        ExternalRecord {
            id: self.id(),
            kind: self.kind.clone(),
            content: self.content.clone(),
            comment: self.comment.clone(),
            priority: self.preference,
        }
    }
}

/// `<TYPE>-<operation id>` for a record that carries an opngw marker.
pub(super) fn record_id(kind: &str, comment: &str) -> Option<String> {
    let operation = comment.strip_prefix(MARKER)?.parse::<Uuid>().ok()?;
    kind.bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        .then(|| format!("{kind}-{operation}"))
}

/// A zone name as opngw stores it for a record (the "zone ID").
pub(super) fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone.len() <= 253
        && !zone.starts_with('.')
        && !zone.ends_with('.')
        && !zone.contains("..")
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The form fields that name a record's value in `add`, and the old value in `update`/`delete`.
fn value_fields(
    kind: &str,
    value: &str,
    preference: Option<u16>,
) -> Result<Vec<(&'static str, String)>, String> {
    Ok(match kind {
        "A" | "AAAA" => vec![("ipAddress", value.to_owned())],
        "CNAME" => vec![("cname", value.to_owned())],
        "TXT" => vec![("text", value.to_owned()), ("splitText", "false".into())],
        "MX" => {
            let (pref, exchange) = split_mx(value);
            vec![
                ("exchange", exchange),
                ("preference", mx_preference(pref, preference)?.to_string()),
            ]
        }
        "NS" => vec![("nameServer", value.to_owned())],
        "SRV" => match rdata::parse("SRV", value)? {
            rdata::Value::Srv {
                priority,
                weight,
                port,
                target,
            } => vec![
                ("priority", priority.to_string()),
                ("weight", weight.to_string()),
                ("port", port.to_string()),
                ("target", target),
            ],
            _ => return Err("invalid SRV value".into()),
        },
        "CAA" => match rdata::parse("CAA", value)? {
            rdata::Value::Caa { flags, tag, value } => {
                vec![("flags", flags.to_string()), ("tag", tag), ("value", value)]
            }
            _ => return Err("invalid CAA value".into()),
        },
        other => {
            return Err(format!(
                "Technitium records of type {other} are not managed by opngw"
            ));
        }
    })
}

/// The MX preference: the canonical form's (ADR-0115), else the separate one (email), else 10.
pub(super) fn mx_preference(canonical: Option<&str>, separate: Option<u16>) -> Result<u16, String> {
    canonical.map_or(Ok(separate.unwrap_or(10)), |p| {
        p.parse::<u16>()
            .map_err(|_| "invalid MX preference".to_owned())
    })
}

/// The fields that give an `update` its new value: the `add` fields renamed `new…`.
fn new_value_fields(
    kind: &str,
    value: &str,
    preference: Option<u16>,
) -> Vec<(&'static str, String)> {
    if kind == "CNAME" {
        // CNAME is a single record: `cname` is the new target, set by the caller.
        return Vec::new();
    }
    let renamed = |key: &str| -> &'static str {
        match key {
            "ipAddress" => "newIpAddress",
            "text" => "newText",
            "exchange" => "newExchange",
            "preference" => "newPreference",
            "nameServer" => "newNameServer",
            "priority" => "newPriority",
            "weight" => "newWeight",
            "port" => "newPort",
            "target" => "newTarget",
            "flags" => "newFlags",
            "tag" => "newTag",
            "value" => "newValue",
            _ => "",
        }
    };
    value_fields(kind, value, preference)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, v)| {
            let key = renamed(key);
            (!key.is_empty()).then_some((key, v))
        })
        .collect()
}

/// A short, token-free message from a Technitium answer.
fn answer_error(answer: &Value) -> String {
    match answer["status"].as_str() {
        Some("invalid-token") => "the Technitium API token is invalid or expired".into(),
        Some("error") => {
            let message = answer["errorMessage"].as_str().unwrap_or("unknown error");
            let message: String = message.chars().take(200).collect();
            format!("Technitium: {message}")
        }
        _ => "Technitium returned an unexpected answer".into(),
    }
}

/// The calls of one provider.
pub(super) struct Api<'a> {
    client: &'a Client,
    url: &'a str,
    token: &'a str,
}

impl<'a> Api<'a> {
    pub(super) const fn new(client: &'a Client, url: &'a str, token: &'a str) -> Self {
        Self { client, url, token }
    }

    async fn call(&self, path: &str, fields: &[(&str, String)]) -> Result<Value, String> {
        let mut form: Vec<(&str, &str)> = vec![("token", self.token)];
        form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
        let answer = self
            .client
            .post_form(&format!("{}/api/{path}", self.url), &form)
            .await?;
        if answer["status"] == "ok" {
            Ok(answer["response"].clone())
        } else {
            Err(answer_error(&answer))
        }
    }

    async fn raw_records(&self, zone: &str, name: &str) -> Result<Vec<Raw>, String> {
        let response = self
            .call(
                "zones/records/get",
                &[("zone", zone.to_owned()), ("domain", name.to_owned())],
            )
            .await?;
        let items = response["records"]
            .as_array()
            .ok_or("Technitium returned an invalid record list")?;
        let mut records = Vec::with_capacity(items.len());
        for item in items {
            // The API filters by name; compare again (Technitium keeps the case it was given).
            if !item["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
            {
                return Err("Technitium returned a record for a different name".into());
            }
            let kind = item["type"]
                .as_str()
                .ok_or("Technitium record has no type")?
                .to_owned();
            let data = &item["rData"];
            let field = |key: &str| data[key].as_str().map(str::to_owned);
            let (value, content) = match kind.as_str() {
                "A" | "AAAA" => {
                    let ip = field("ipAddress").ok_or("Technitium record has no address")?;
                    (ip.clone(), ip)
                }
                "CNAME" => {
                    let target = field("cname").ok_or("Technitium CNAME has no target")?;
                    (target.clone(), target)
                }
                "TXT" => {
                    let text = field("text").ok_or("Technitium TXT record has no text")?;
                    let joined = data["characterStrings"].as_array().map_or_else(
                        || text.clone(),
                        |parts| parts.iter().filter_map(Value::as_str).collect::<String>(),
                    );
                    (text, joined)
                }
                "MX" => {
                    let exchange = field("exchange").ok_or("Technitium MX has no exchange")?;
                    (exchange.clone(), exchange)
                }
                "NS" => {
                    let server = field("nameServer").unwrap_or_default();
                    (server.clone(), server)
                }
                "SRV" => {
                    let srv = format!(
                        "{} {} {} {}",
                        data["priority"].as_u64().unwrap_or_default(),
                        data["weight"].as_u64().unwrap_or_default(),
                        data["port"].as_u64().unwrap_or_default(),
                        field("target").unwrap_or_default().trim_end_matches('.')
                    );
                    (srv.clone(), srv)
                }
                "CAA" => {
                    let caa = format!(
                        "{} {} \"{}\"",
                        data["flags"].as_u64().unwrap_or_default(),
                        field("tag").unwrap_or_default(),
                        field("value").unwrap_or_default()
                    );
                    (caa.clone(), caa)
                }
                _ => (data.to_string(), data.to_string()),
            };
            records.push(Raw {
                kind,
                content,
                value,
                comment: item["comments"]
                    .as_str()
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned),
                preference: data["preference"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok()),
                ttl: item["ttl"].as_u64().unwrap_or(60),
            });
        }
        Ok(records)
    }
}

#[async_trait::async_trait]
impl RecordProvider for Api<'_> {
    /// The longest zone the token may see that contains `name` (Primary or Forwarder zones,
    /// which hold records; secondary and stub zones are read-only copies).
    async fn zone_for_name(&self, name: &str) -> Result<String, String> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let response = self.call("zones/list", &[]).await?;
        let zones: Vec<String> = response["zones"]
            .as_array()
            .ok_or("Technitium returned an invalid zone list")?
            .iter()
            .filter(|zone| {
                matches!(zone["type"].as_str(), Some("Primary" | "Forwarder"))
                    && zone["disabled"] != true
            })
            .filter_map(|zone| zone["name"].as_str().map(str::to_ascii_lowercase))
            .collect();
        let labels: Vec<&str> = name.split('.').collect();
        for start in 0..labels.len() {
            let candidate = labels[start..].join(".");
            if zones.contains(&candidate) && valid_zone(&candidate) {
                return Ok(candidate);
            }
        }
        Err(format!("no Technitium zone found for {name}"))
    }

    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
        let zone = self.zone_for_name(name).await?;
        Ok(self
            .raw_records(&zone, name)
            .await?
            .iter()
            .map(Raw::external)
            .collect())
    }

    /// Creates a previously absent record marked with `operation_id`; a retry finds the marked
    /// record instead of creating a second one.
    async fn ensure_managed_record(
        &self,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: Uuid,
        sets: bool,
    ) -> Result<(String, String), String> {
        let fields = value_fields(kind, content, priority)?;
        let zone = self.zone_for_name(name).await?;
        let raw = self.raw_records(&zone, name).await?;
        let records: Vec<ExternalRecord> = raw.iter().map(Raw::external).collect();
        let marker = format!("{MARKER}{operation_id}");
        if let Some(record) = records
            .iter()
            .find(|record| record.comment.as_deref() == Some(&marker))
        {
            if record.kind != kind
                || preview_action_in(kind, content, &records, sets) != PreviewAction::Exists
            {
                return Err("the marked DNS record differs from the requested value".into());
            }
            let id = record
                .id
                .clone()
                .ok_or("the marked DNS record has an invalid ID")?;
            return Ok((zone, id));
        }
        if preview_action_in(kind, content, &records, sets) != PreviewAction::Create {
            return Err("a DNS record already exists at this name or type".into());
        }
        let mut form = vec![
            ("zone", zone.clone()),
            ("domain", name.to_owned()),
            ("type", kind.to_owned()),
            ("ttl", TTL.to_owned()),
            ("comments", marker.clone()),
        ];
        form.extend(fields);
        let response = self.call("zones/records/add", &form).await?;
        let added = &response["addedRecord"];
        if added["comments"].as_str() != Some(marker.as_str())
            || added["type"].as_str() != Some(kind)
        {
            return Err("Technitium did not confirm the record".into());
        }
        let id = record_id(kind, &marker).ok_or("invalid record type")?;
        Ok((zone, id))
    }

    /// Updates (`desired`) or deletes (`None`) one record opngw created, after re-checking its
    /// zone, marker, type and old value.
    #[allow(clippy::too_many_arguments)]
    async fn mutate_managed_record(
        &self,
        name: &str,
        kind: &str,
        old_content: &str,
        desired: Option<&str>,
        operation_id: Uuid,
        zone_id: &str,
        record_id: &str,
        sets: bool,
    ) -> Result<(), ManagedMutationError> {
        let marker = format!("{MARKER}{operation_id}");
        if !valid_zone(zone_id) || self::record_id(kind, &marker).as_deref() != Some(record_id) {
            return Err(ManagedMutationError::Conflict);
        }
        let actual_zone = self
            .zone_for_name(name)
            .await
            .map_err(|_| ManagedMutationError::Unavailable)?;
        if !actual_zone.eq_ignore_ascii_case(zone_id) {
            return Err(ManagedMutationError::Conflict);
        }
        let raw = self
            .raw_records(&actual_zone, name)
            .await
            .map_err(|_| ManagedMutationError::Unavailable)?;
        let Some(owned) = raw
            .iter()
            .find(|record| record.id().as_deref() == Some(record_id))
        else {
            // The delete may have succeeded before the last answer was lost.
            return if desired.is_none() {
                Ok(())
            } else {
                Err(ManagedMutationError::Conflict)
            };
        };
        if owned.comment.as_deref() != Some(marker.as_str()) || owned.kind != kind {
            return Err(ManagedMutationError::Conflict);
        }
        let owned_record = owned.external();
        let content_matches =
            |candidate: &str| super::content_matches(kind, candidate, &owned_record);
        let base = |path: &str| {
            let mut form = vec![
                ("zone", actual_zone.clone()),
                ("domain", name.to_owned()),
                ("type", kind.to_owned()),
            ];
            if path != "zones/records/delete" || kind != "CNAME" {
                form.extend(value_fields(kind, &owned.value, owned.preference).unwrap_or_default());
            }
            form
        };
        if let Some(desired) = desired {
            if content_matches(desired) {
                return Ok(());
            }
            if !content_matches(old_content) {
                return Err(ManagedMutationError::Conflict);
            }
            let others: Vec<ExternalRecord> = raw
                .iter()
                .filter(|record| record.id().as_deref() != Some(record_id))
                .map(Raw::external)
                .collect();
            if preview_action_in(kind, desired, &others, sets) != PreviewAction::Create {
                return Err(ManagedMutationError::Conflict);
            }
            let mut form = base("zones/records/update");
            if kind == "CNAME" {
                form.retain(|(key, _)| *key != "cname");
                form.push(("cname", desired.to_owned()));
            }
            form.extend(new_value_fields(kind, desired, owned.preference));
            form.push(("ttl", owned.ttl.to_string()));
            form.push(("comments", marker.clone()));
            let response = self
                .call("zones/records/update", &form)
                .await
                .map_err(|_| ManagedMutationError::Unavailable)?;
            if response["updatedRecord"]["comments"].as_str() != Some(marker.as_str()) {
                return Err(ManagedMutationError::Unavailable);
            }
        } else {
            if !content_matches(old_content) {
                return Err(ManagedMutationError::Conflict);
            }
            self.call("zones/records/delete", &base("zones/records/delete"))
                .await
                .map_err(|_| ManagedMutationError::Unavailable)?;
        }
        Ok(())
    }

    /// Adds the DNS-01 TXT record `fqdn` = `value`, marked like a managed record; returns
    /// `<zone>/<record id>` for [`Api::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String, String> {
        let name = fqdn.trim_end_matches('.');
        let zone = self.zone_for_name(name).await?;
        // A retry after a lost answer finds its own record with the same value.
        if let Some(id) = self
            .raw_records(&zone, name)
            .await?
            .iter()
            .filter(|record| record.kind == "TXT" && record.content == value)
            .find_map(Raw::id)
        {
            return Ok(format!("{zone}/{id}"));
        }
        let marker = format!("{MARKER}{}", Uuid::now_v7());
        let form = [
            ("zone", zone.clone()),
            ("domain", name.to_owned()),
            ("type", "TXT".to_owned()),
            ("ttl", TTL.to_owned()),
            ("text", value.to_owned()),
            ("splitText", "false".to_owned()),
            ("comments", marker.clone()),
        ];
        self.call("zones/records/add", &form).await?;
        let id = record_id("TXT", &marker).ok_or("invalid marker")?;
        Ok(format!("{zone}/{id}"))
    }

    /// Removes the TXT record [`Api::present`] created – only if it still carries its marker
    /// and value.
    async fn cleanup(&self, fqdn: &str, value: &str, reference: &str) -> Result<(), String> {
        let name = fqdn.trim_end_matches('.');
        let (zone, id) = reference
            .split_once('/')
            .filter(|(zone, _)| valid_zone(zone))
            .ok_or("invalid record reference")?;
        let raw = self.raw_records(zone, name).await?;
        let Some(owned) = raw
            .iter()
            .find(|record| record.id().as_deref() == Some(id) && record.content == value)
        else {
            return Ok(());
        };
        let mut form = vec![
            ("zone", zone.to_owned()),
            ("domain", name.to_owned()),
            ("type", "TXT".to_owned()),
        ];
        form.extend(value_fields("TXT", &owned.value, None)?);
        self.call("zones/records/delete", &form).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
