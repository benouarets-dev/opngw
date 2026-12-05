//! Database webhooks (ADR-0128 §6): the events of a stream that match a webhook's tables and
//! types, written into a queue of the environment or started as workflow instances. Both are
//! idempotent per event (the queue message id and the instance id derive from the cursor), so a
//! batch retried after a partial failure adds no duplicates while the first copies exist.

use opngw_core::manifest::{DatabaseWebhook, WebhookTarget};
use serde_json::{Value, json};

use crate::api::AppState;
use crate::store::AppDeployment;

/// Messages per insert into the queue database (a send's batch limit).
const QUEUE_BATCH: usize = 100;
/// Longest pause between attempts of a failing webhook, in seconds.
pub const MAX_BACKOFF: u64 = 300;

/// The pause before attempt `attempts + 1` of a failing webhook: 1 s, doubling, at most 5 min.
#[must_use]
pub fn backoff(attempts: u32) -> std::time::Duration {
    let seconds = 1u64
        .checked_shl(attempts.saturating_sub(1))
        .unwrap_or(MAX_BACKOFF)
        .min(MAX_BACKOFF);
    std::time::Duration::from_secs(seconds)
}

/// The table of an event as the manifest names it: `schema.table` on PostgreSQL, the name on
/// SQLite.
fn table_of(event: &Value) -> String {
    let table = event["table"].as_str().unwrap_or_default();
    if event["engine"] == "postgres" {
        format!("{}.{table}", event["schema"].as_str().unwrap_or_default())
    } else {
        table.to_owned()
    }
}

/// Whether a webhook wants an event.
#[must_use]
pub fn matches(webhook: &DatabaseWebhook, event: &Value) -> bool {
    let kind = event["type"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    (webhook.tables.is_empty() || webhook.tables.contains(&table_of(event)))
        && (webhook.events.is_empty() || webhook.events.contains(&kind))
}

/// The event as its webhook delivers it: with `"webhook": "<name>"`.
fn body(webhook: &str, event: &Value) -> Value {
    let mut body = event.clone();
    body["webhook"] = Value::String(webhook.to_owned());
    body
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The queue message id of an event for a webhook.
#[must_use]
pub fn message_id(resource: &str, webhook: &str, cursor: &str) -> String {
    format!("chg-{resource}-{webhook}-{cursor}")
}

/// The workflow instance id of an event for a webhook (ADR-0091's ids: at most 100 characters).
#[must_use]
pub fn instance_id(webhook: &str, cursor: &str) -> String {
    format!("{webhook}-{cursor}")
}

/// Writes `events` (all matching) to the webhook's target.
///
/// # Errors
///
/// The target is missing or refused; nothing after the failing event was written.
pub async fn deliver(
    state: &AppState,
    d: &AppDeployment,
    (resource, webhook): (&str, &DatabaseWebhook),
    events: &[Value],
) -> Result<(), String> {
    match &webhook.target {
        WebhookTarget::Queue(queue) => {
            let database = crate::queues::database_of(state, d.application_id, &d.environment)
                .await?
                .ok_or("the environment has no queue database yet")?;
            for chunk in events.chunks(QUEUE_BATCH) {
                let rows: Vec<Value> = chunk
                    .iter()
                    .map(|event| {
                        let cursor = event["cursor"].as_str().unwrap_or_default();
                        json!({
                            "id": message_id(resource, &webhook.name, cursor),
                            "body": hex(body(&webhook.name, event).to_string().as_bytes()),
                        })
                    })
                    .collect();
                crate::queues::query(
                    state,
                    database,
                    &crate::queues::SCHEMA,
                    vec![json!({
                        "sql": "INSERT INTO messages (queue, id, body, content_type, enqueued_at, visible_at) SELECT ?1, value ->> '$.id', unhex(value ->> '$.body'), 'json', ?2, ?2 + coalesce((SELECT delivery_delay_ms FROM queues WHERE name = ?1), 0) FROM json_each(?3) WHERE true ON CONFLICT (id) DO NOTHING",
                        "params": [queue, now_ms(), Value::from(rows).to_string()],
                    })],
                )
                .await?;
            }
            state
                .runner_hub
                .queues
                .sent(d.application_id, &d.environment, None);
            Ok(())
        }
        WebhookTarget::Workflow(workflow) => {
            for event in events {
                let cursor = event["cursor"].as_str().unwrap_or_default();
                let name = instance_id(&webhook.name, cursor);
                match crate::workflows::create(
                    state,
                    d,
                    (workflow.as_str(), Some(name.as_str())),
                    &body(&webhook.name, event),
                    None,
                )
                .await
                {
                    Ok(_) | Err(crate::workflows::CreateError::Exists) => {}
                    Err(e) => return Err(format!("workflow {workflow}: {e}")),
                }
            }
            Ok(())
        }
    }
}

fn now_ms() -> i64 {
    i64::try_from(crate::clock::now().unix_timestamp_nanos() / 1_000_000).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn webhook(tables: &[&str], events: &[&str]) -> DatabaseWebhook {
        DatabaseWebhook {
            name: "w".into(),
            tables: tables.iter().map(|t| (*t).to_owned()).collect(),
            events: events.iter().map(|e| (*e).to_owned()).collect(),
            target: WebhookTarget::Queue("q".into()),
        }
    }

    #[test]
    fn filters_by_table_and_type() {
        let pg = json!({ "engine": "postgres", "schema": "public", "table": "orders", "type": "INSERT" });
        let lite =
            json!({ "engine": "sqlite", "schema": "main", "table": "orders", "type": "DELETE" });
        assert!(matches(&webhook(&[], &[]), &pg));
        assert!(matches(&webhook(&["public.orders"], &["insert"]), &pg));
        assert!(!matches(&webhook(&["orders"], &[]), &pg));
        assert!(!matches(&webhook(&[], &["update", "delete"]), &pg));
        assert!(matches(&webhook(&["orders"], &["delete"]), &lite));
    }

    #[test]
    fn retries_back_off_and_ids_are_stable() {
        assert_eq!(backoff(1).as_secs(), 1);
        assert_eq!(backoff(2).as_secs(), 2);
        assert_eq!(backoff(9).as_secs(), 256);
        assert_eq!(backoff(10).as_secs(), 300);
        assert_eq!(backoff(200).as_secs(), 300);
        assert_eq!(
            message_id("db", "new-orders", "0000000000000042"),
            "chg-db-new-orders-0000000000000042"
        );
        let id = instance_id(&"w".repeat(40), "0000000001c19238-00000001");
        assert!(crate::workflows::valid_instance_name(&id), "{id}");
        assert_eq!(body("w", &json!({ "id": "x" }))["webhook"], "w");
    }
}
