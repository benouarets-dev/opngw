//! Delivery events after the relay (ADR-0108 §11, §12): delivery status notifications (RFC 3464)
//! and feedback reports (RFC 5965) that come back to a message's return path through the edges,
//! the suppressions they cause, and the signed webhooks that carry events to applications.

use std::time::Duration;

use serde_json::json;
use uuid::Uuid;

use super::Email;
use crate::clock;
use crate::store::{
    EmailEvent, EmailMessage, Suppression, SuppressionScope, WebhookDelivery, new_email_event,
};

/// Local part prefix of the envelope sender: `bounce-<message id>@<return path>.<domain>`.
pub const BOUNCE_PREFIX: &str = "bounce-";

/// The message id of a return-path local part (`bounce-<32 hex>`).
#[must_use]
pub fn bounce_message(local: &str) -> Option<Uuid> {
    let hex = local.strip_prefix(BOUNCE_PREFIX)?;
    (hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| Uuid::parse_str(hex).ok())
        .flatten()
}

/// One recipient of a delivery status notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientStatus {
    /// Lowercase address.
    pub recipient: String,
    /// `failed`, `delayed`, `delivered`, `relayed` or `expanded`.
    pub action: String,
    /// `5.1.1` and the like.
    pub status: String,
    pub diagnostic: Option<String>,
}

/// What a message at the return path reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// RFC 3464.
    Delivery(Vec<RecipientStatus>),
    /// RFC 5965 (`Feedback-Type`, the original recipient when given).
    Feedback {
        kind: String,
        recipient: Option<String>,
    },
    /// Anything else (auto-replies): ignored.
    Other,
}

/// Paragraphs of `text` as unfolded `(lowercase name, value)` fields.
fn paragraphs(text: &str) -> Vec<Vec<(String, String)>> {
    let mut out: Vec<Vec<(String, String)>> = Vec::new();
    let mut current: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = current.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && !name.is_empty()
            && !name.contains(' ')
        {
            current.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// The address of a typed field value (`rfc822; a@example.org` or `<a@example.org>`).
fn address(value: &str) -> Option<String> {
    let value = value.rsplit_once(';').map_or(value, |(_, a)| a).trim();
    let value = value.trim_start_matches('<').trim_end_matches('>').trim();
    value
        .contains('@')
        .then(|| value.to_ascii_lowercase())
        .filter(|a| a.len() <= 254 && !a.contains(char::is_whitespace))
}

/// Reads a message that arrived at a return path.
#[must_use]
pub fn parse_report(raw: &[u8]) -> Report {
    let text = String::from_utf8_lossy(raw);
    let blocks = paragraphs(&text);
    let field = |block: &[(String, String)], name: &str| {
        block
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    if let Some(block) = blocks
        .iter()
        .find(|b| b.iter().any(|(n, _)| n == "feedback-type"))
    {
        return Report::Feedback {
            kind: field(block, "feedback-type")
                .unwrap_or_default()
                .to_ascii_lowercase(),
            recipient: field(block, "original-rcpt-to").and_then(|v| address(&v)),
        };
    }
    let mut statuses = Vec::new();
    for block in &blocks {
        let Some(action) = field(block, "action") else {
            continue;
        };
        let Some(recipient) = field(block, "final-recipient")
            .or_else(|| field(block, "original-recipient"))
            .and_then(|v| address(&v))
        else {
            continue;
        };
        let status = field(block, "status")
            .and_then(|s| s.split_whitespace().next().map(str::to_owned))
            .unwrap_or_default();
        statuses.push(RecipientStatus {
            recipient,
            action: action.to_ascii_lowercase(),
            status,
            diagnostic: field(block, "diagnostic-code").map(|d| crate::invoke::cut(&d, 300)),
        });
    }
    if statuses.is_empty() {
        Report::Other
    } else {
        Report::Delivery(statuses)
    }
}

/// What a failure with the enhanced status `status` (`5.1.1`) does to the address, after
/// Cloudflare's Email Service (ADR-0123 §6): the suppression reason and how long it lasts (`None`
/// = never), or nothing when the status is about the message, not the address. Used for
/// delivery status notifications and for direct delivery's own SMTP answers alike.
#[must_use]
pub fn classify(status: &str) -> Option<(&'static str, Option<time::Duration>)> {
    match status {
        // The mailbox or the domain does not exist; null MX (RFC 7505).
        "5.1.1" | "5.1.2" | "5.1.3" | "5.1.6" | "5.1.10" => Some(("hard_bounce", None)),
        // Mailbox full.
        "5.2.2" | "4.2.2" => Some(("soft_bounce", Some(time::Duration::hours(24)))),
        // Too large; policy and content: about this message.
        "5.3.4" => None,
        s if s.starts_with("5.7.") => None,
        s if s.starts_with("5.") => Some(("hard_bounce", Some(time::Duration::days(7)))),
        _ => None,
    }
}

/// Whether a permanent failure with `status` suppresses the address for good or for a while.
#[must_use]
pub fn hard_bounce(status: &str) -> bool {
    classify(status).is_some_and(|(reason, _)| reason == "hard_bounce")
}

/// The enhanced status code (RFC 3463) in an SMTP reply or diagnostic, e.g. `5.1.1` in
/// `550 5.1.1 user unknown`; without one, the class of the reply code (`5.0.0`, `4.0.0`).
#[must_use]
pub fn status_of(reply: &str) -> Option<String> {
    let enhanced = reply
        .split(|c: char| c.is_whitespace() || c == ';')
        .find(|word| {
            let parts: Vec<&str> = word.split('.').collect();
            parts.len() == 3
                && matches!(parts[0], "2" | "4" | "5")
                && parts[1..]
                    .iter()
                    .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        });
    if let Some(found) = enhanced {
        return Some(found.to_owned());
    }
    reply
        .split(|c: char| !c.is_ascii_digit())
        .find(|w| w.len() == 3 && matches!(w.as_bytes()[0], b'2' | b'4' | b'5'))
        .map(|code| format!("{}.0.0", &code[..1]))
}

/// The suppression of `recipient` that a failure of `message` with `status` causes, if any.
#[must_use]
pub fn suppression_for(
    message: &EmailMessage,
    recipient: &str,
    status: &str,
    detail: Option<String>,
) -> Option<Suppression> {
    let (reason, lasts) = classify(status)?;
    Some(suppression(message, recipient, reason, lasts, detail))
}

/// A suppression of `recipient` because of `message`, from now on for `lasts` (`None` = never).
#[must_use]
pub fn suppression(
    message: &EmailMessage,
    recipient: &str,
    reason: &str,
    lasts: Option<time::Duration>,
    detail: Option<String>,
) -> Suppression {
    let now = clock::now();
    // Bounces and complaints apply to the sending domain of the message (ADR-0117 §6).
    Suppression {
        id: Uuid::now_v7(),
        tenant_id: message.tenant_id,
        address: recipient.to_ascii_lowercase(),
        scope: SuppressionScope::SendingDomain(message.from_domain.to_ascii_lowercase()),
        reason: reason.to_owned(),
        note: None,
        detail,
        message_id: Some(message.id),
        created_at: now,
        updated_at: now,
        expires_at: lasts.map(|d| now + d),
    }
}

/// Events and suppressions of a report about `message`.
#[must_use]
pub fn outcome(message: &EmailMessage, report: &Report) -> (Vec<EmailEvent>, Vec<Suppression>) {
    let mut events = Vec::new();
    let mut suppressions = Vec::new();
    let known = |r: &str| message.recipients.iter().any(|m| m == r);
    match report {
        Report::Delivery(list) => {
            for s in list.iter().filter(|s| known(&s.recipient)) {
                let detail = Some(match &s.diagnostic {
                    Some(d) => format!("{} {d}", s.status),
                    None => s.status.clone(),
                });
                let kind = match s.action.as_str() {
                    "failed" => "bounced",
                    "delayed" => "deferred",
                    "delivered" | "relayed" | "expanded" => "delivered",
                    _ => continue,
                };
                events.push(new_email_event(
                    message,
                    kind,
                    Some(s.recipient.clone()),
                    detail.clone(),
                ));
                if kind == "bounced"
                    && let Some(suppression) =
                        suppression_for(message, &s.recipient, &s.status, detail)
                {
                    suppressions.push(suppression);
                }
            }
        }
        Report::Feedback { kind, recipient } => {
            let recipient = recipient
                .clone()
                .filter(|r| known(r))
                .or_else(|| (message.recipients.len() == 1).then(|| message.recipients[0].clone()));
            let detail = Some(format!("feedback-type {kind}"));
            events.push(new_email_event(
                message,
                "complained",
                recipient.clone(),
                detail.clone(),
            ));
            if let Some(address) = recipient {
                suppressions.push(suppression(message, &address, "complaint", None, detail));
            }
        }
        Report::Other => {}
    }
    (events, suppressions)
}

/// Records what a report at the return path says about `message`.
///
/// # Errors
///
/// Returns the store's error.
pub async fn record_report(
    email: &Email,
    message: &EmailMessage,
    raw: &[u8],
) -> Result<(), String> {
    let report = parse_report(raw);
    let (events, suppressions) = outcome(message, &report);
    for suppression in &suppressions {
        email
            .store
            .add_suppression(suppression, None)
            .await
            .map_err(|e| e.to_string())?;
    }
    email
        .store
        .record_email_events(&events)
        .await
        .map_err(|e| e.to_string())?;
    email
        .queue_bounce_notice(message, &super::notice::bounced(&events))
        .await;
    if !events.is_empty() {
        email.wake();
    }
    Ok(())
}

// ------------------------------------------------------------------------------------ webhooks

/// Pauses before the second, third … webhook attempt; after the last one it is dropped.
const WEBHOOK_BACKOFF: [Duration; 6] = [
    Duration::from_mins(1),
    Duration::from_mins(5),
    Duration::from_mins(30),
    Duration::from_hours(2),
    Duration::from_hours(6),
    Duration::from_hours(12),
];
/// How long a claimed delivery is reserved.
const WEBHOOK_LEASE: Duration = Duration::from_secs(60);

/// The JSON of one event as webhooks receive it.
#[must_use]
pub fn webhook_payload(event: &EmailEvent) -> serde_json::Value {
    json!({
        "id": event.id,
        "type": event.kind,
        "created_at": clock::format(event.created_at),
        "tenant_id": event.tenant_id,
        "message_id": event.message_id,
        "recipient": event.recipient,
        "detail": event.detail,
        "domain": event.from_domain,
        "application_id": event.application_id,
    })
}

/// The body and `x-opngw-signature` of an event for a webhook with `secret`.
#[must_use]
pub fn signed(event: &EmailEvent, secret: &[u8], now: i64) -> (Vec<u8>, String) {
    let body = webhook_payload(event).to_string().into_bytes();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut message = format!("{now}.").into_bytes();
    message.extend_from_slice(&body);
    let tag = ring::hmac::sign(&key, &message);
    (
        body,
        format!("t={now},v1={}", opngw_core::audit::hex(tag.as_ref())),
    )
}

/// What a webhook delivery needs: the HTTP sender and the vault that holds the secrets.
#[derive(Clone)]
pub(super) struct WebhookPost {
    pub(super) sender: crate::export::Sender,
    pub(super) vault: std::sync::Arc<opngw_pki::vault::Vault>,
}

impl WebhookPost {
    async fn post(&self, delivery: &WebhookDelivery) -> Result<(), String> {
        let secret = self
            .vault
            .open(
                &format!("email-webhook:{}", delivery.webhook.id),
                &delivery.webhook.sealed_secret,
            )
            .map_err(|_| "the vault cannot open the signing secret".to_owned())?;
        let (body, signature) = signed(&delivery.event, &secret, clock::now().unix_timestamp());
        self.sender
            .post(
                &delivery.webhook.url,
                body,
                &[
                    ("x-opngw-signature", signature),
                    ("x-opngw-event-id", delivery.event.id.to_string()),
                ],
            )
            .await
    }
}

impl Email {
    /// Sends a test event to a webhook at once.
    ///
    /// # Errors
    ///
    /// Returns why the webhook did not accept it.
    pub async fn test_webhook(&self, webhook: &crate::store::EmailWebhook) -> Result<(), String> {
        let event = EmailEvent {
            id: Uuid::now_v7(),
            tenant_id: webhook.tenant_id,
            message_id: Uuid::nil(),
            kind: "test".into(),
            recipient: None,
            detail: Some("a test event".into()),
            from_domain: String::new(),
            application_id: webhook.application_id,
            created_at: clock::now(),
        };
        self.webhooks
            .post(&WebhookDelivery {
                webhook: webhook.clone(),
                event,
                attempts: 0,
            })
            .await
    }

    /// One pass over due webhook deliveries; how many were attempted.
    pub async fn deliver_webhooks(&self) -> usize {
        let now = clock::now();
        let due = match self
            .store
            .claim_webhook_deliveries(now, now + WEBHOOK_LEASE, 16)
            .await
        {
            Ok(due) => due,
            Err(error) => {
                tracing::error!(%error, "email webhook deliveries not readable");
                return 0;
            }
        };
        let count = due.len();
        let mut set = tokio::task::JoinSet::new();
        for delivery in due {
            let post = self.webhooks.clone();
            set.spawn(async move {
                let result = post.post(&delivery).await;
                (delivery, result)
            });
        }
        while let Some(done) = set.join_next().await {
            let Ok((delivery, result)) = done else {
                continue;
            };
            let retry_at = result.as_ref().err().and_then(|_| {
                usize::try_from(delivery.attempts)
                    .ok()
                    .and_then(|n| WEBHOOK_BACKOFF.get(n))
                    .map(|pause| clock::now() + *pause)
            });
            if let Err(error) = &result {
                tracing::warn!(webhook = %delivery.webhook.id, %error, "email webhook not accepted");
            }
            if let Err(error) = self
                .store
                .finish_webhook_delivery(
                    delivery.webhook.id,
                    delivery.event.id,
                    result,
                    retry_at,
                    clock::now(),
                )
                .await
            {
                tracing::error!(%error, "email webhook delivery not recorded");
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DSN: &str = "From: MAILER-DAEMON@relay.example\r\nTo: bounce-0190@opngw-bounce.example.com\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nYour message could not be delivered.\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; relay.example\r\n\r\nFinal-Recipient: rfc822; Gone@Example.org\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 user\r\n unknown\r\n\r\nFinal-Recipient: rfc822; full@example.org\r\nAction: failed\r\nStatus: 5.2.2\r\n\r\nFinal-Recipient: rfc822; slow@example.org\r\nAction: delayed\r\nStatus: 4.4.7\r\n\r\n--b--\r\n";

    const ARF: &str = "Content-Type: multipart/report; report-type=feedback-report; boundary=x\r\n\r\n--x\r\nContent-Type: message/feedback-report\r\n\r\nFeedback-Type: abuse\r\nUser-Agent: Example/1.0\r\nVersion: 1\r\nOriginal-Rcpt-To: <a@example.org>\r\n\r\n--x--\r\n";

    fn message(recipients: &[&str]) -> EmailMessage {
        let now = clock::now();
        EmailMessage {
            id: Uuid::now_v7(),
            tenant_id: Uuid::now_v7(),
            key_id: None,
            idempotency_key: None,
            request_hash: Vec::new(),
            from_address: "noreply@example.com".into(),
            from_domain: "example.com".into(),
            recipients: recipients.iter().map(|r| (*r).to_owned()).collect(),
            size: 1,
            status: crate::store::MessageStatus::Sent,
            attempts: 1,
            last_error: None,
            next_attempt_at: now,
            created_at: now,
            updated_at: now,
            sent_at: Some(now),
            source: "api".into(),
            application_id: None,
            environment: None,
            binding: None,
        }
    }

    #[test]
    fn delivery_reports_become_events_and_hard_bounces_suppress() {
        let report = parse_report(DSN.as_bytes());
        let Report::Delivery(list) = &report else {
            panic!("{report:?}")
        };
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].recipient, "gone@example.org");
        assert_eq!(
            list[0].diagnostic.as_deref(),
            Some("smtp; 550 5.1.1 user unknown")
        );
        let m = message(&["gone@example.org", "full@example.org", "slow@example.org"]);
        let (events, suppressions) = outcome(&m, &report);
        let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["bounced", "bounced", "deferred"]);
        assert_eq!(suppressions.len(), 2, "5.2.2 is a soft bounce");
        assert_eq!(suppressions[0].address, "gone@example.org");
        assert_eq!(suppressions[0].reason, "hard_bounce");
        assert_eq!(
            suppressions[0].expires_at, None,
            "5.1.1: the mailbox does not exist"
        );
        assert_eq!(suppressions[1].address, "full@example.org");
        assert_eq!(suppressions[1].reason, "soft_bounce");
        assert!(suppressions[1].expires_at.is_some());
        // Recipients the message did not have are ignored.
        let (events, _) = outcome(&message(&["other@example.org"]), &report);
        assert!(events.is_empty());
    }

    #[test]
    fn feedback_reports_are_complaints() {
        let report = parse_report(ARF.as_bytes());
        assert_eq!(
            report,
            Report::Feedback {
                kind: "abuse".into(),
                recipient: Some("a@example.org".into())
            }
        );
        let (events, suppressions) =
            outcome(&message(&["a@example.org", "b@example.org"]), &report);
        assert_eq!(events[0].kind, "complained");
        assert_eq!(suppressions[0].reason, "complaint");
        assert_eq!(
            parse_report(b"Subject: out of office\r\n\r\nback monday"),
            Report::Other
        );
    }

    #[test]
    fn return_path_locals_name_messages_and_signatures_verify() {
        let id = Uuid::now_v7();
        assert_eq!(bounce_message(&format!("bounce-{}", id.simple())), Some(id));
        assert_eq!(bounce_message("bounce-xyz"), None);
        assert_eq!(bounce_message("SRS0=a=b=c=d"), None);
        assert!(hard_bounce("5.1.1") && !hard_bounce("5.7.1") && !hard_bounce("4.4.7"));
        assert_eq!(
            classify("5.4.1"),
            Some(("hard_bounce", Some(time::Duration::days(7))))
        );
        assert_eq!(classify("5.3.4"), None);
        assert_eq!(
            status_of("550 5.1.1 <a@b.example>: user unknown").as_deref(),
            Some("5.1.1")
        );
        assert_eq!(status_of("smtp; 554 rejected").as_deref(), Some("5.0.0"));
        assert_eq!(
            status_of("451 4.7.1 try again later").as_deref(),
            Some("4.7.1")
        );
        assert_eq!(status_of("no reply"), None);
        let m = message(&["a@example.org"]);
        let event = new_email_event(&m, "sent", None, None);
        let (body, signature) = signed(&event, b"secret", 1_700_000_000);
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"secret");
        let mut signed_text = b"1700000000.".to_vec();
        signed_text.extend_from_slice(&body);
        let tag = ring::hmac::sign(&key, &signed_text);
        assert_eq!(
            signature,
            format!("t=1700000000,v1={}", opngw_core::audit::hex(tag.as_ref()))
        );
    }
}
