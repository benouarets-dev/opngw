//! Bounce notices to the sender (ADR-0117 §8): like Cloudflare's Email Service, a hard bounce
//! also mails the sender address. A notice is an ordinary queued message from
//! `mailer-daemon@<sending domain>`, signed with the domain's DKIM key, naming each bounced
//! recipient with its diagnostic and the original `Message-ID` — never the content. Notices
//! never cause notices, and none goes to a suppressed sender.

use std::fmt::Write as _;

use lettre::message::Mailbox;
use opngw_pki::vault::Vault;
use ring::digest::{SHA256, digest};
use uuid::Uuid;

use super::{IDEMPOTENCY_HOURS, Outgoing, compose};
use crate::audit::AuditEntry;
use crate::clock;
use crate::store::{EmailMessage, EmailStore, Enqueued, MessageStatus};

/// The `source` of a notice.
pub const SOURCE: &str = "notice";

/// What queueing a notice needs besides the store.
#[derive(Clone, Copy)]
#[allow(missing_debug_implementations)] // holds the vault
pub struct Notices<'a> {
    pub vault: &'a Vault,
    /// The tenant's queue limit (`[email] queue_limit`).
    pub queue_limit: u32,
}

/// The notice about `bounced` (recipient, diagnostic) recipients of `message`, composed.
fn notice(message: &EmailMessage, bounced: &[(String, String)], id: Uuid) -> Option<Vec<u8>> {
    let daemon = format!("mailer-daemon@{}", message.from_domain);
    let from = Mailbox::new(Some("Mail Delivery System".into()), daemon.parse().ok()?);
    let to: Mailbox = message.from_address.parse().ok()?;
    let original = format!("<{}@{}>", message.id.simple(), message.from_domain);
    let mut text = format!(
        "This is the mail system at {}.\r\n\r\nYour message could not be delivered to the \
         following recipients; the failure is permanent and will not be retried:\r\n\r\n",
        message.from_domain
    );
    for (recipient, detail) in bounced {
        let _ = write!(text, "  {recipient}\r\n    {detail}\r\n\r\n");
    }
    let _ = write!(
        text,
        "Original message: {original}\r\nQueued: {}\r\n",
        clock::format(message.created_at)
    );
    let outgoing = Outgoing {
        from,
        to: vec![to],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        subject: "Undelivered Mail Returned to Sender".into(),
        text: Some(text),
        html: None,
        headers: vec![
            ("Auto-Submitted".into(), "auto-generated".into()),
            ("In-Reply-To".into(), original.clone()),
            ("References".into(), original),
        ],
        attachments: Vec::new(),
    };
    compose(&outgoing, id).ok()
}

/// Queues a bounce notice to the sender of `message` for its `bounced` recipients (recipient,
/// diagnostic); does nothing for a notice, without bounces, or when the sender is suppressed.
/// The same bounces of a message are noticed once (an idempotency key of their recipients).
///
/// # Errors
///
/// Returns what went wrong; the caller logs it (a lost notice never fails a delivery).
pub async fn queue(
    store: &dyn EmailStore,
    notices: Notices<'_>,
    message: &EmailMessage,
    bounced: &[(String, String)],
) -> Result<bool, String> {
    if bounced.is_empty() || message.source == SOURCE {
        return Ok(false);
    }
    let sender = message.from_address.to_ascii_lowercase();
    let suppressed = store
        .suppressed_addresses(
            message.tenant_id,
            &message.from_domain,
            std::slice::from_ref(&sender),
        )
        .await
        .map_err(|e| e.to_string())?;
    if !suppressed.is_empty() {
        return Ok(false);
    }
    let id = Uuid::now_v7();
    let Some(content) = notice(message, bounced, id) else {
        return Ok(false);
    };
    let mut recipients: Vec<&str> = bounced.iter().map(|(r, _)| r.as_str()).collect();
    recipients.sort_unstable();
    let hash = digest(&SHA256, recipients.join(",").as_bytes());
    let key = format!(
        "bounce-notice:{}:{}",
        message.id.simple(),
        hash.as_ref()
            .iter()
            .take(16)
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    );
    let now = clock::now();
    let notice = EmailMessage {
        id,
        tenant_id: message.tenant_id,
        key_id: None,
        idempotency_key: Some(key),
        request_hash: hash.as_ref().to_vec(),
        from_address: format!("mailer-daemon@{}", message.from_domain),
        from_domain: message.from_domain.clone(),
        recipients: vec![sender],
        size: i64::try_from(content.len()).unwrap_or(i64::MAX),
        status: MessageStatus::Queued,
        attempts: 0,
        last_error: None,
        next_attempt_at: now,
        created_at: now,
        updated_at: now,
        sent_at: None,
        source: SOURCE.into(),
        application_id: message.application_id,
        environment: None,
        binding: None,
    };
    let sealed = notices
        .vault
        .seal(&format!("email-message:{id}"), &content)
        .map_err(|e| e.to_string())?;
    let entry = AuditEntry::new(None, "email.notice", format!("email-message:{id}"))
        .tenant(message.tenant_id)
        .after(serde_json::json!({
            "about": message.id,
            "to": notice.recipients,
            "bounced": bounced.len(),
        }));
    let window = now - time::Duration::hours(IDEMPOTENCY_HOURS);
    match store
        .enqueue_email(
            &notice,
            &sealed,
            i64::from(notices.queue_limit),
            window,
            entry,
        )
        .await
    {
        Ok(Enqueued::New) => Ok(true),
        Ok(Enqueued::Existing(_)) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

/// The bounced recipients of `events` with their diagnostics.
#[must_use]
pub fn bounced(events: &[crate::store::EmailEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter(|e| e.kind == "bounced")
        .filter_map(|e| {
            Some((
                e.recipient.clone()?,
                e.detail.clone().unwrap_or_else(|| "rejected".into()),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_name_recipients_and_the_original_but_no_content() {
        let now = clock::now();
        let message = EmailMessage {
            id: Uuid::now_v7(),
            tenant_id: Uuid::now_v7(),
            key_id: None,
            idempotency_key: None,
            request_hash: Vec::new(),
            from_address: "shop@example.com".into(),
            from_domain: "example.com".into(),
            recipients: vec!["gone@x.test".into()],
            size: 10,
            status: MessageStatus::Sent,
            attempts: 1,
            last_error: None,
            next_attempt_at: now,
            created_at: now,
            updated_at: now,
            sent_at: None,
            source: "api".into(),
            application_id: None,
            environment: None,
            binding: None,
        };
        let raw = notice(
            &message,
            &[("gone@x.test".into(), "550 5.1.1 no such user".into())],
            Uuid::now_v7(),
        )
        .unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("Mail Delivery System"));
        assert!(text.contains("<mailer-daemon@example.com>"));
        assert!(text.contains("To: shop@example.com"));
        assert!(text.contains("Auto-Submitted: auto-generated"));
        assert!(text.contains("gone@x.test"));
        assert!(text.contains(&format!("<{}@example.com>", message.id.simple())));
    }
}
