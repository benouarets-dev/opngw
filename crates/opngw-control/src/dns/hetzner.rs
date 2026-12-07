//! Hetzner DNS (ADR-0168): the third adapter of the provider-neutral record contract, through the
//! Hetzner Cloud API (`https://api.hetzner.cloud/v1`, zones and record sets).
//!
//! Every call carries the API token of a Hetzner Console project (read and write) as a bearer
//! token. The zone of a name is found by walking up the name (`GET /zones?name=`); the zone ID
//! opngw stores is the zone's name, which the API takes wherever it takes the zone's ID.
//!
//! Hetzner keeps records as record sets per name (relative to the zone, `@` for the apex) and
//! type, and every value of a set has its own `comment`. opngw writes
//! `opngw-managed:<operation id>` into the comment of the value it creates – as with Technitium
//! (ADR-0116) – and derives the stable record ID `<TYPE>-<operation id>` from it. It adds and
//! removes only its own values (`actions/add_records`, `actions/remove_records`), so foreign values
//! in the same record set stay (ADR-0115); a value alone in its record set is replaced in one step
//! (`actions/set_records`). An update or delete re-reads the record sets at the name, finds the
//! value by its ID and re-checks its marker, type and old value first.
//!
//! Answers `429` and `5xx` are retried after 1, 2 and 4 s (or the longer `Retry-After`), then the
//! call fails. Errors name the HTTP status and Hetzner's `error.code`, never the token or a request
//! body. Changes are asynchronous actions, polled (`GET /actions/{id}`) until they finish, at most
//! 30 s.

use std::time::Duration;

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::technitium::{MARKER, mx_preference, record_id, valid_zone};
use super::{
    Client, ExternalRecord, ManagedMutationError, PreviewAction, RecordProvider, content_matches,
    preview_action_in, rdata, split_mx, txt_content,
};

/// TTL of the record sets opngw creates (the other adapters use the same).
const TTL: u64 = 60;
/// Retries after `429` or `5xx`.
const RETRIES: u32 = 3;
/// One step of the backoff: 1 s, so the waits are 1, 2 and 4 s (a millisecond in tests).
#[cfg(not(test))]
const UNIT: Duration = Duration::from_secs(1);
#[cfg(test)]
const UNIT: Duration = Duration::from_millis(1);
/// Longest wait before a retry, in [`UNIT`]s, whatever `Retry-After` asks for.
const MAX_WAIT_UNITS: u32 = 30;
/// How long an action may run.
const ACTION_DEADLINE: Duration = Duration::from_secs(30);
/// Pause between two looks at a running action.
#[cfg(not(test))]
const ACTION_POLL: Duration = Duration::from_millis(500);
#[cfg(test)]
const ACTION_POLL: Duration = Duration::from_millis(1);
/// Longest character-string of a TXT value.
const TXT_CHUNK: usize = 255;
/// Pages of 100 record sets read at one name at most.
const MAX_PAGES: u32 = 10;

/// One value of a record set as Hetzner returns it.
#[derive(Debug, Clone)]
struct Raw {
    kind: String,
    /// The value exactly as Hetzner keeps it; `remove_records` names it so.
    value: String,
    /// Comparable content: the address, target without trailing dot, joined TXT text or MX
    /// exchange.
    content: String,
    comment: Option<String>,
    /// MX preference.
    priority: Option<u16>,
}

impl Raw {
    fn new(kind: &str, value: &str, comment: Option<&str>) -> Self {
        let trimmed = value.trim();
        let (content, priority) = match kind {
            "CNAME" | "NS" => (trimmed.trim_end_matches('.').to_ascii_lowercase(), None),
            "TXT" => (txt_content(trimmed), None),
            "MX" => {
                let (preference, exchange) = split_mx(trimmed);
                (exchange, preference.and_then(|p| p.parse::<u16>().ok()))
            }
            "SRV" => {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                let content = match parts.as_slice() {
                    [priority, weight, port, target] => format!(
                        "{priority} {weight} {port} {}",
                        target.trim_end_matches('.').to_ascii_lowercase()
                    ),
                    _ => trimmed.to_owned(),
                };
                (content, None)
            }
            _ => (trimmed.to_owned(), None),
        };
        Self {
            kind: kind.to_owned(),
            value: value.to_owned(),
            content,
            comment: comment.filter(|c| !c.is_empty()).map(str::to_owned),
            priority,
        }
    }

    fn id(&self) -> Option<String> {
        record_id(&self.kind, self.comment.as_deref()?)
    }

    fn external(&self) -> ExternalRecord {
        ExternalRecord {
            id: self.id(),
            kind: self.kind.clone(),
            content: self.content.clone(),
            comment: self.comment.clone(),
            priority: self.priority,
        }
    }
}

/// A DNS name opngw puts into a URL: letters, digits, `-`, `_`, `.` and a leading `*` label.
fn valid_name(name: &str) -> bool {
    let rest = name.strip_prefix("*.").unwrap_or(name);
    valid_zone(rest)
}

/// `name` relative to `zone`: `@` for the apex.
fn relative(name: &str, zone: &str) -> Option<String> {
    if name.eq_ignore_ascii_case(zone) {
        return Some("@".into());
    }
    let cut = name.len().checked_sub(zone.len() + 1)?;
    (name.is_char_boundary(cut)
        && name[cut..].starts_with('.')
        && name[cut + 1..].eq_ignore_ascii_case(zone)
        && cut > 0)
        .then(|| name[..cut].to_ascii_lowercase())
}

/// A host name in zone-file form: absolute, with trailing dot.
fn absolute(host: &str) -> String {
    format!("{}.", host.trim().trim_end_matches('.'))
}

/// A TXT text as Hetzner takes it: quoted character-strings of at most 255 bytes, `"` and `\`
/// escaped (hcloud's `zoneutil.FormatTXTRecord`).
fn format_txt(text: &str) -> String {
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if current.len() + c.len_utf8() > TXT_CHUNK {
            chunks.push(std::mem::take(&mut current));
        }
        current.push(c);
    }
    if !current.is_empty() || chunks.is_empty() {
        chunks.push(current);
    }
    chunks
        .iter()
        .map(|chunk| format!("\"{}\"", chunk.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The value Hetzner stores for opngw's canonical `content` (ADR-0115) of `kind`; `preference` is
/// the MX preference when `content` is the exchange alone.
fn hetzner_value(kind: &str, content: &str, preference: Option<u16>) -> Result<String, String> {
    Ok(match kind {
        "A" | "AAAA" => content.trim().to_owned(),
        "CNAME" | "NS" => absolute(content),
        "TXT" => format_txt(content.trim()),
        "MX" => {
            let (canonical, exchange) = split_mx(content);
            format!(
                "{} {}",
                mx_preference(canonical, preference)?,
                absolute(&exchange)
            )
        }
        "SRV" => match rdata::parse("SRV", content)? {
            rdata::Value::Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {}", absolute(&target)),
            _ => return Err("invalid SRV value".into()),
        },
        "CAA" => match rdata::parse("CAA", content)? {
            rdata::Value::Caa { flags, tag, value } => format!("{flags} {tag} \"{value}\""),
            _ => return Err("invalid CAA value".into()),
        },
        other => {
            return Err(format!(
                "Hetzner records of type {other} are not managed by opngw"
            ));
        }
    })
}

/// Hetzner's `error.code` (a short identifier such as `rate_limit_exceeded`), or `unknown`.
fn error_code(code: &Value) -> String {
    let code: String = code
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect();
    if code.is_empty() {
        "unknown".into()
    } else {
        code
    }
}

/// A token- and body-free message for a failed answer.
fn answer_error(status: StatusCode, body: &Value) -> String {
    format!(
        "Hetzner DNS answered HTTP {} ({})",
        status.as_u16(),
        error_code(&body["error"]["code"])
    )
}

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

    /// One API call; `429` and `5xx` are retried with backoff (see the module documentation).
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let url = format!("{}{path}", self.base);
        let mut attempt = 0;
        loop {
            let answer = self
                .client
                .exchange(method.clone(), &url, self.token, body)
                .await
                .map_err(|e| format!("Hetzner DNS: {e}"))?;
            if answer.status.is_success() {
                return Ok(answer.body);
            }
            let retry =
                answer.status == StatusCode::TOO_MANY_REQUESTS || answer.status.is_server_error();
            if !retry || attempt >= RETRIES {
                return Err(answer_error(answer.status, &answer.body));
            }
            let backoff = 1_u32 << attempt;
            let asked = answer
                .retry_after
                .map_or(0, |seconds| u32::try_from(seconds).unwrap_or(u32::MAX));
            tokio::time::sleep(UNIT * backoff.max(asked).min(MAX_WAIT_UNITS)).await;
            attempt += 1;
        }
    }

    /// Waits for the action in a change's answer to finish.
    async fn finish(&self, answer: &Value) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + ACTION_DEADLINE;
        let mut action = answer["action"].clone();
        loop {
            match action["status"].as_str() {
                Some("success") => return Ok(()),
                Some("error") => {
                    return Err(format!(
                        "Hetzner DNS action failed ({})",
                        error_code(&action["error"]["code"])
                    ));
                }
                Some("running") => {}
                _ => return Err("Hetzner DNS returned no action".into()),
            }
            let id = action["id"]
                .as_u64()
                .ok_or("Hetzner DNS returned an action without ID")?;
            if tokio::time::Instant::now() >= deadline {
                return Err("Hetzner DNS action did not finish within 30 s".into());
            }
            tokio::time::sleep(ACTION_POLL).await;
            let polled = self
                .request(Method::GET, &format!("/actions/{id}"), None)
                .await?;
            action = polled["action"].clone();
        }
    }

    /// Every value of every record set at `name` (absolute, lower case) in `zone`.
    async fn raw_records(&self, zone: &str, name: &str) -> Result<Vec<Raw>, String> {
        let relative = relative(name, zone).ok_or("the name is not in the Hetzner DNS zone")?;
        let mut records = Vec::new();
        for page in 1..=MAX_PAGES {
            let path = format!("/zones/{zone}/rrsets?name={relative}&per_page=100&page={page}");
            let answer = self.request(Method::GET, &path, None).await?;
            let sets = answer["rrsets"]
                .as_array()
                .ok_or("Hetzner DNS returned an invalid record list")?;
            for set in sets {
                // The API filters by name; compare again.
                if !set["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&relative))
                {
                    return Err("Hetzner DNS returned a record for a different name".into());
                }
                let kind = set["type"]
                    .as_str()
                    .ok_or("Hetzner DNS record set has no type")?;
                let values = set["records"]
                    .as_array()
                    .ok_or("Hetzner DNS record set has no records")?;
                for value in values {
                    let text = value["value"]
                        .as_str()
                        .ok_or("Hetzner DNS record has no value")?;
                    records.push(Raw::new(kind, text, value["comment"].as_str()));
                }
            }
            if sets.len() < 100 {
                return Ok(records);
            }
        }
        Err("DNS record list exceeded the safe pagination limit".into())
    }

    /// Adds one value with its comment: to the record set if one of `kind` exists at the name
    /// (`exists`), else as a new record set.
    async fn add(
        &self,
        zone: &str,
        relative: &str,
        kind: &str,
        value: &str,
        comment: &str,
        exists: bool,
    ) -> Result<(), String> {
        let records = json!([{ "value": value, "comment": comment }]);
        let answer = if exists {
            let path = format!("/zones/{zone}/rrsets/{relative}/{kind}/actions/add_records");
            self.request(Method::POST, &path, Some(&json!({ "records": records })))
                .await?
        } else {
            let body = json!({ "name": relative, "type": kind, "ttl": TTL, "records": records });
            self.request(Method::POST, &format!("/zones/{zone}/rrsets"), Some(&body))
                .await?
        };
        self.finish(&answer).await
    }

    /// Removes exactly `values` (as Hetzner keeps them) from the record set of `kind`; other values
    /// stay.
    async fn remove(
        &self,
        zone: &str,
        relative: &str,
        kind: &str,
        values: &[&Raw],
    ) -> Result<(), String> {
        let records: Vec<Value> = values
            .iter()
            .map(|record| json!({ "value": record.value }))
            .collect();
        let path = format!("/zones/{zone}/rrsets/{relative}/{kind}/actions/remove_records");
        let answer = self
            .request(Method::POST, &path, Some(&json!({ "records": records })))
            .await?;
        self.finish(&answer).await
    }

    /// Replaces the record set of `kind`, which holds only opngw's value, with `value`.
    async fn replace(
        &self,
        zone: &str,
        relative: &str,
        kind: &str,
        value: &str,
        comment: &str,
    ) -> Result<(), String> {
        let path = format!("/zones/{zone}/rrsets/{relative}/{kind}/actions/set_records");
        let body = json!({ "records": [{ "value": value, "comment": comment }] });
        let answer = self.request(Method::POST, &path, Some(&body)).await?;
        self.finish(&answer).await
    }
}

/// A name as the adapter uses it: lower case, without trailing dot.
fn plain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[async_trait::async_trait]
impl RecordProvider for Api<'_> {
    /// The longest primary zone (at least two labels) the token sees that contains `name`.
    async fn zone_for_name(&self, name: &str) -> Result<String, String> {
        let name = plain(name);
        if !valid_name(&name) {
            return Err("invalid DNS name".into());
        }
        let labels: Vec<&str> = name.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            if !valid_zone(&candidate) {
                continue;
            }
            let answer = self
                .request(Method::GET, &format!("/zones?name={candidate}"), None)
                .await?;
            let zones = answer["zones"]
                .as_array()
                .ok_or("Hetzner DNS returned an invalid zone list")?;
            // Secondary zones are read-only copies of another server's zone.
            if zones.iter().any(|zone| {
                zone["name"]
                    .as_str()
                    .is_some_and(|n| n.trim_end_matches('.').eq_ignore_ascii_case(&candidate))
                    && zone["mode"].as_str().is_none_or(|mode| mode == "primary")
            }) {
                return Ok(candidate);
            }
        }
        Err(format!("no Hetzner DNS zone found for {name}"))
    }

    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String> {
        let name = plain(name);
        let zone = self.zone_for_name(&name).await?;
        Ok(self
            .raw_records(&zone, &name)
            .await?
            .iter()
            .map(Raw::external)
            .collect())
    }

    /// Creates a previously absent value marked with `operation_id`; a retry finds the marked
    /// value instead of adding a second one.
    async fn ensure_managed_record(
        &self,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: Uuid,
        sets: bool,
    ) -> Result<(String, String), String> {
        let value = hetzner_value(kind, content, priority)?;
        let name = plain(name);
        let zone = self.zone_for_name(&name).await?;
        let relative = relative(&name, &zone).ok_or("the name is not in the Hetzner DNS zone")?;
        let raw = self.raw_records(&zone, &name).await?;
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
        let exists = raw.iter().any(|record| record.kind == kind);
        self.add(&zone, &relative, kind, &value, &marker, exists)
            .await?;
        let id = record_id(kind, &marker).ok_or("invalid record type")?;
        let confirmed = self
            .raw_records(&zone, &name)
            .await?
            .iter()
            .any(|record| record.id().as_deref() == Some(id.as_str()));
        if !confirmed {
            return Err("Hetzner DNS did not confirm the record".into());
        }
        Ok((zone, id))
    }

    /// Updates (`desired`) or deletes (`None`) one value opngw created, after re-checking its
    /// zone, marker, type and old value.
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
        let unavailable = |_: String| ManagedMutationError::Unavailable;
        let marker = format!("{MARKER}{operation_id}");
        if !valid_zone(zone_id) || self::record_id(kind, &marker).as_deref() != Some(record_id) {
            return Err(ManagedMutationError::Conflict);
        }
        let name = plain(name);
        let zone = self.zone_for_name(&name).await.map_err(unavailable)?;
        if !zone.eq_ignore_ascii_case(zone_id) {
            return Err(ManagedMutationError::Conflict);
        }
        let relative = relative(&name, &zone).ok_or(ManagedMutationError::Conflict)?;
        let raw = self.raw_records(&zone, &name).await.map_err(unavailable)?;
        let owned: Vec<&Raw> = raw
            .iter()
            .filter(|record| record.id().as_deref() == Some(record_id))
            .collect();
        let Some(first) = owned.first().copied() else {
            // The delete may have succeeded before the last answer was lost.
            return if desired.is_none() {
                Ok(())
            } else {
                Err(ManagedMutationError::Conflict)
            };
        };
        if owned
            .iter()
            .any(|record| record.comment.as_deref() != Some(marker.as_str()) || record.kind != kind)
        {
            return Err(ManagedMutationError::Conflict);
        }
        let holds =
            |record: &Raw, candidate: &str| content_matches(kind, candidate, &record.external());
        let Some(desired) = desired else {
            if !owned.iter().all(|record| holds(record, old_content)) {
                return Err(ManagedMutationError::Conflict);
            }
            return self
                .remove(&zone, &relative, kind, &owned)
                .await
                .map_err(unavailable);
        };
        if owned.iter().any(|record| holds(record, desired)) {
            // Done before; an update cut short after its add leaves the old value next to the
            // new one, so that one goes now.
            let stale: Vec<&Raw> = owned
                .iter()
                .copied()
                .filter(|record| !holds(record, desired) && holds(record, old_content))
                .collect();
            if !stale.is_empty() {
                self.remove(&zone, &relative, kind, &stale)
                    .await
                    .map_err(unavailable)?;
            }
            return Ok(());
        }
        if owned.len() != 1 || !holds(first, old_content) {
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
        let value = hetzner_value(kind, desired, first.priority)
            .map_err(|_| ManagedMutationError::Conflict)?;
        let alone = raw.iter().filter(|record| record.kind == kind).count() == 1;
        if alone {
            self.replace(&zone, &relative, kind, &value, &marker)
                .await
                .map_err(unavailable)
        } else {
            // Add first, so the set never loses opngw's value; a retry removes a left-over old one.
            self.add(&zone, &relative, kind, &value, &marker, true)
                .await
                .map_err(unavailable)?;
            self.remove(&zone, &relative, kind, &[first])
                .await
                .map_err(unavailable)
        }
    }

    /// Adds the DNS-01 TXT value `fqdn` = `value`, marked like a managed record; returns
    /// `<zone>/<record id>` for [`Api::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String, String> {
        let name = plain(fqdn);
        let zone = self.zone_for_name(&name).await?;
        let relative = relative(&name, &zone).ok_or("the name is not in the Hetzner DNS zone")?;
        let raw = self.raw_records(&zone, &name).await?;
        // A retry after a lost answer finds its own value.
        if let Some(id) = raw
            .iter()
            .filter(|record| record.kind == "TXT" && record.content == value)
            .find_map(Raw::id)
        {
            return Ok(format!("{zone}/{id}"));
        }
        let marker = format!("{MARKER}{}", Uuid::now_v7());
        let exists = raw.iter().any(|record| record.kind == "TXT");
        self.add(&zone, &relative, "TXT", &format_txt(value), &marker, exists)
            .await?;
        let id = record_id("TXT", &marker).ok_or("invalid marker")?;
        Ok(format!("{zone}/{id}"))
    }

    /// Removes the TXT value [`Api::present`] created – only if it still carries its marker and
    /// value.
    async fn cleanup(&self, fqdn: &str, value: &str, reference: &str) -> Result<(), String> {
        let name = plain(fqdn);
        let (zone, id) = reference
            .split_once('/')
            .filter(|(zone, _)| valid_zone(zone))
            .ok_or("invalid record reference")?;
        let relative = relative(&name, zone).ok_or("invalid record reference")?;
        let raw = self.raw_records(zone, &name).await?;
        let owned: Vec<&Raw> = raw
            .iter()
            .filter(|record| {
                record.kind == "TXT"
                    && record.id().as_deref() == Some(id)
                    && record.content == value
            })
            .collect();
        if owned.is_empty() {
            return Ok(());
        }
        self.remove(zone, &relative, "TXT", &owned).await
    }
}

#[cfg(test)]
mod tests;
