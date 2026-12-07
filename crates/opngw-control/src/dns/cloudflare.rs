//! Cloudflare (ADR-0018, ADR-0065): the first adapter of the provider-neutral record contract.
//!
//! Every call carries the API token as a bearer token (permission "Zone → DNS → Edit"). The zone
//! is found by walking up the name. opngw writes `opngw-managed:<operation id>` into a record's
//! `comment` and keeps Cloudflare's own zone and record IDs; an update or delete re-reads the
//! records at the name, finds the record by its ID, re-checks its marker, type and old value, and
//! only then sends the PATCH or DELETE.

use hyper::Method;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Client, ExternalRecord, ManagedMutationError, PreviewAction, RecordProvider, content_matches,
    preview_action_in, rdata, split_mx, txt_content, valid_provider_id,
};

/// The calls of one provider.
pub(super) struct Api<'a> {
    client: &'a Client,
    /// API base without trailing `/`.
    base: &'a str,
    token: &'a str,
}

impl<'a> Api<'a> {
    pub(super) const fn new(client: &'a Client, base: &'a str, token: &'a str) -> Self {
        Self {
            client,
            base,
            token,
        }
    }
}

#[async_trait::async_trait]
impl RecordProvider for Api<'_> {
    /// Zone id for a name: the longest suffix (at least two labels) Cloudflare knows.
    async fn zone_for_name(&self, name: &str) -> Result<String, String> {
        let (client, api, token) = (self.client, self.base, self.token);
        let labels: Vec<&str> = name.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let response = client
                .call(
                    Method::GET,
                    &format!("{api}/zones?name={candidate}"),
                    token,
                    None,
                )
                .await?;
            if let Some(id) = response["result"][0]["id"].as_str() {
                return Ok(id.to_owned());
            }
        }
        Err(format!("no Cloudflare zone found for {name}"))
    }

    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
        let (client, api, token) = (self.client, self.base, self.token);
        let zone = self.zone_for_name(name).await?;
        let mut records = Vec::new();
        for page in 1..=10 {
            let url = format!(
                "{api}/zones/{zone}/dns_records?name.exact={name}&per_page=100&page={page}"
            );
            let response = client.call(Method::GET, &url, token, None).await?;
            let items = response["result"]
                .as_array()
                .ok_or("Cloudflare returned an invalid DNS record list")?;
            for item in items {
                // API filtering is not an authorization or equality check; compare the name again.
                if item["name"].as_str() != Some(name) {
                    return Err("Cloudflare returned a record for a different name".into());
                }
                let kind = item["type"]
                    .as_str()
                    .ok_or("Cloudflare record has no type")?;
                let content = item["content"]
                    .as_str()
                    .ok_or("Cloudflare record has no content")?;
                records.push(ExternalRecord {
                    id: item["id"].as_str().map(str::to_owned),
                    kind: kind.to_owned(),
                    content: cloudflare_content(kind, content, &item["data"]),
                    comment: item["comment"].as_str().map(str::to_owned),
                    priority: item["priority"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok()),
                });
            }
            if items.len() < 100 {
                return Ok(records);
            }
        }
        Err("DNS record list exceeded the safe pagination limit".into())
    }

    async fn ensure_managed_record(
        &self,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: Uuid,
        sets: bool,
    ) -> Result<(String, String), String> {
        let (client, api, token) = (self.client, self.base, self.token);
        let records = self.records_at(name).await?;
        let marker = format!("opngw-managed:{operation_id}");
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
                .as_deref()
                .filter(|id| valid_provider_id(id))
                .ok_or("the marked DNS record has an invalid ID")?;
            let zone = self.zone_for_name(name).await?;
            if !valid_provider_id(&zone) {
                return Err("the DNS zone has an invalid ID".into());
            }
            return Ok((zone, id.to_owned()));
        }
        if preview_action_in(kind, content, &records, sets) != PreviewAction::Create {
            return Err("a DNS record already exists at this name or type".into());
        }
        let zone = self.zone_for_name(name).await?;
        if !valid_provider_id(&zone) {
            return Err("the DNS zone has an invalid ID".into());
        }
        let mut body = cloudflare_body(kind, content, priority)?;
        body["name"] = json!(name);
        body["ttl"] = json!(60);
        body["comment"] = json!(marker);
        let response = client
            .call(
                Method::POST,
                &format!("{api}/zones/{zone}/dns_records"),
                token,
                Some(&body),
            )
            .await?;
        if response["success"] == false {
            return Err("DNS provider rejected the create".into());
        }
        let record_id = response["result"]["id"]
            .as_str()
            .filter(|id| valid_provider_id(id))
            .ok_or("DNS provider returned no valid record ID")?;
        Ok((zone, record_id.to_owned()))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
        let (client, api, token) = (self.client, self.base, self.token);
        if !valid_provider_id(zone_id) || !valid_provider_id(record_id) {
            return Err(ManagedMutationError::Conflict);
        }
        let actual_zone = self
            .zone_for_name(name)
            .await
            .map_err(|_| ManagedMutationError::Unavailable)?;
        if actual_zone != zone_id {
            return Err(ManagedMutationError::Conflict);
        }
        let records = self
            .records_at(name)
            .await
            .map_err(|_| ManagedMutationError::Unavailable)?;
        let owned = records
            .iter()
            .find(|record| record.id.as_deref() == Some(record_id));
        let Some(owned) = owned else {
            // The DELETE may have succeeded before the last response was lost.
            return if desired.is_none() {
                Ok(())
            } else {
                Err(ManagedMutationError::Conflict)
            };
        };
        if owned.comment.as_deref() != Some(&format!("opngw-managed:{operation_id}"))
            || owned.kind != kind
        {
            return Err(ManagedMutationError::Conflict);
        }
        let matches = |candidate: &str| content_matches(kind, candidate, owned);
        if let Some(desired) = desired {
            if matches(desired) {
                return Ok(());
            }
            if !matches(old_content) {
                return Err(ManagedMutationError::Conflict);
            }
            let others: Vec<_> = records
                .iter()
                .filter(|record| record.id.as_deref() != Some(record_id))
                .cloned()
                .collect();
            if preview_action_in(kind, desired, &others, sets) != PreviewAction::Create {
                return Err(ManagedMutationError::Conflict);
            }
            let mut body =
                cloudflare_body(kind, desired, None).map_err(|_| ManagedMutationError::Conflict)?;
            body["name"] = json!(name);
            body["comment"] = json!(format!("opngw-managed:{operation_id}"));
            let response = client
                .call(
                    Method::PATCH,
                    &format!("{api}/zones/{zone_id}/dns_records/{record_id}"),
                    token,
                    Some(&body),
                )
                .await
                .map_err(|_| ManagedMutationError::Unavailable)?;
            if response["success"] == false || response["result"]["id"].as_str() != Some(record_id)
            {
                return Err(ManagedMutationError::Unavailable);
            }
        } else {
            if !matches(old_content) {
                return Err(ManagedMutationError::Conflict);
            }
            let response = client
                .call(
                    Method::DELETE,
                    &format!("{api}/zones/{zone_id}/dns_records/{record_id}"),
                    token,
                    None,
                )
                .await
                .map_err(|_| ManagedMutationError::Unavailable)?;
            if response["success"] == false || response["result"]["id"].as_str() != Some(record_id)
            {
                return Err(ManagedMutationError::Unavailable);
            }
        }
        Ok(())
    }

    /// Creates an unmarked TXT record; returns `<zone>/<record id>` for [`Api::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String, String> {
        let (client, api, token) = (self.client, self.base, self.token);
        let name = fqdn.trim_end_matches('.');
        let zone = self.zone_for_name(name).await?;
        let body = json!({ "type": "TXT", "name": name, "content": value, "ttl": 60 });
        let response = client
            .call(
                Method::POST,
                &format!("{api}/zones/{zone}/dns_records"),
                token,
                Some(&body),
            )
            .await?;
        let id = response["result"]["id"]
            .as_str()
            .ok_or("Cloudflare returned no record id")?;
        Ok(format!("{zone}/{id}"))
    }

    async fn cleanup(&self, _fqdn: &str, _value: &str, record: &str) -> Result<(), String> {
        let (client, api, token) = (self.client, self.base, self.token);
        let (zone, id) = record.split_once('/').ok_or("invalid record reference")?;
        client
            .call(
                Method::DELETE,
                &format!("{api}/zones/{zone}/dns_records/{id}"),
                token,
                None,
            )
            .await?;
        Ok(())
    }
}

/// A Cloudflare record's content in opngw's comparable form: TXT joined, SRV and CAA canonical
/// from the structured `data` (Cloudflare's `content` leaves the SRV priority out).
fn cloudflare_content(kind: &str, content: &str, data: &Value) -> String {
    match kind {
        "TXT" => txt_content(content),
        "SRV" if data.is_object() => format!(
            "{} {} {} {}",
            data["priority"].as_u64().unwrap_or_default(),
            data["weight"].as_u64().unwrap_or_default(),
            data["port"].as_u64().unwrap_or_default(),
            data["target"]
                .as_str()
                .unwrap_or_default()
                .trim_end_matches('.')
        ),
        "CAA" if data.is_object() => format!(
            "{} {} \"{}\"",
            data["flags"].as_u64().unwrap_or_default(),
            data["tag"].as_str().unwrap_or_default(),
            data["value"].as_str().unwrap_or_default()
        ),
        _ => content.to_owned(),
    }
}

/// The type and value fields of a Cloudflare create or update. `content` is the canonical form
/// (ADR-0115), or for MX also the exchange alone with `priority` (the email code).
fn cloudflare_body(kind: &str, content: &str, priority: Option<u16>) -> Result<Value, String> {
    let mut body = json!({ "type": kind });
    match kind {
        "MX" => {
            let (preference, exchange) = split_mx(content);
            let preference = match preference {
                Some(p) => p.parse::<u16>().map_err(|_| "invalid MX preference")?,
                None => priority.unwrap_or(10),
            };
            body["content"] = json!(exchange);
            body["priority"] = json!(preference);
        }
        "SRV" | "CAA" => {
            body["data"] = match rdata::parse(kind, content)? {
                rdata::Value::Srv {
                    priority,
                    weight,
                    port,
                    target,
                } => {
                    json!({ "priority": priority, "weight": weight, "port": port, "target": target })
                }
                rdata::Value::Caa { flags, tag, value } => {
                    json!({ "flags": flags, "tag": tag, "value": value })
                }
                _ => return Err("unexpected record value".into()),
            };
        }
        "A" | "AAAA" | "CNAME" => {
            body["content"] = json!(content);
            body["proxied"] = json!(false);
        }
        _ => body["content"] = json!(content),
    }
    Ok(body)
}
