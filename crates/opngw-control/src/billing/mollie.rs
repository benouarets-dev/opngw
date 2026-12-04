//! Mollie (ADR-0110 §4): customers, a `first` payment that creates a mandate, `recurring`
//! payments for invoices (or a `oneoff` payment link without a mandate), and webhooks whose
//! payment is always read back over the API; signed when a webhook secret is configured.

use async_trait::async_trait;
use axum::http::HeaderMap;
use hyper::Method;
use serde_json::{Value, json};
use uuid::Uuid;

use super::http::{Client, Payload};
use super::{
    Collection, CustomerInput, HostedRequest, PaymentProvider, PaymentProviderKind, ProviderEvent,
    WebhookError, WebhookEvents,
};
use crate::store::Invoice;

/// Amount of the `first` payment that creates a mandate (minor units).
pub const MANDATE_CENTS: i64 = 1;

/// Mollie with an API key.
#[derive(Debug)]
pub struct Mollie {
    api: String,
    key: String,
    webhook_secret: Option<String>,
    http: Client,
}

/// Formats minor units as Mollie's decimal string (`12.34`).
#[must_use]
pub fn amount(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let cents = cents.unsigned_abs();
    format!("{sign}{}.{:02}", cents / 100, cents % 100)
}

/// Checks `X-Mollie-Signature` (HMAC-SHA256 of the body, hex, optionally `sha256=`).
///
/// # Errors
///
/// When the signature is malformed or does not match.
pub fn verify_signature(secret: &str, header: &str, body: &[u8]) -> Result<(), &'static str> {
    let hex = header.trim();
    let hex = hex.strip_prefix("sha256=").unwrap_or(hex);
    let expected: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect();
    let expected = expected
        .filter(|e| !e.is_empty())
        .ok_or("the signature is malformed")?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    ring::hmac::verify(&key, body, &expected).map_err(|_| "the signature does not match")
}

/// Signs `body` like Mollie (for tests).
#[must_use]
pub fn sign(secret: &str, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, body);
    format!("sha256={}", super::hex(tag.as_ref()))
}

/// The payment id of a webhook body: `id=tr_…` (form) or a JSON event with `entityId`/`id`.
fn payment_id(body: &[u8]) -> Option<String> {
    let from_form = url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.into_owned());
    let id = from_form.or_else(|| {
        let value: Value = serde_json::from_slice(body).ok()?;
        value["entityId"]
            .as_str()
            .or_else(|| value["id"].as_str())
            .map(str::to_owned)
    })?;
    let valid = id.starts_with("tr_")
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid.then_some(id)
}

/// Mollie refuses webhook URLs it cannot reach (development installations).
fn reachable(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && !matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "::1") | None)
    })
}

impl Mollie {
    /// `api`: `https://api.mollie.com` or a test server.
    #[must_use]
    pub fn new(api: &str, key: String, webhook_secret: Option<String>, http: Client) -> Self {
        Self {
            api: api.trim_end_matches('/').to_owned(),
            key,
            webhook_secret,
            http,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        self.http
            .call(
                method,
                &format!("{}{path}", self.api),
                &self.key,
                body.map_or(Payload::None, Payload::Json),
                idempotency_key,
            )
            .await
    }

    async fn first_payment(&self, request: &HostedRequest<'_>) -> Result<String, String> {
        let mut body = json!({
            "amount": { "currency": request.currency, "value": amount(MANDATE_CENTS) },
            "description": "Payment method",
            "sequenceType": "first",
            "redirectUrl": request.return_url,
            "metadata": {
                "opngw_organization": request.organization.to_string(),
                "purpose": "mandate",
            },
        });
        if reachable(request.webhook_url) {
            body["webhookUrl"] = json!(request.webhook_url);
        }
        let value = self
            .call(
                Method::POST,
                &format!("/v2/customers/{}/payments", request.customer),
                Some(&body),
                None,
            )
            .await?;
        value["_links"]["checkout"]["href"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Mollie answered without a checkout link".into())
    }
}

#[async_trait]
impl PaymentProvider for Mollie {
    fn kind(&self) -> PaymentProviderKind {
        PaymentProviderKind::Mollie
    }

    async fn create_customer(&self, customer: &CustomerInput<'_>) -> Result<String, String> {
        let org = customer.organization.to_string();
        let value = self
            .call(
                Method::POST,
                "/v2/customers",
                Some(&json!({ "name": customer.name, "metadata": { "opngw_organization": org } })),
                Some(&format!("opngw-customer-{org}")),
            )
            .await?;
        value["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Mollie answered without a customer id".into())
    }

    async fn checkout(&self, request: &HostedRequest<'_>) -> Result<String, String> {
        self.first_payment(request).await
    }

    /// Mollie has no customer portal: a new `first` payment replaces the mandate.
    async fn portal(&self, request: &HostedRequest<'_>) -> Result<String, String> {
        self.first_payment(request).await
    }

    async fn collect(
        &self,
        invoice: &Invoice,
        customer: &str,
        mandate: bool,
        request: &HostedRequest<'_>,
    ) -> Result<Collection, String> {
        let mut body = json!({
            "amount": { "currency": invoice.currency, "value": amount(invoice.total_cents) },
            "description": invoice.number,
            "sequenceType": if mandate { "recurring" } else { "oneoff" },
            "metadata": { "opngw_invoice": invoice.id.to_string() },
        });
        if !mandate {
            body["redirectUrl"] = json!(request.return_url);
        }
        if reachable(request.webhook_url) {
            body["webhookUrl"] = json!(request.webhook_url);
        }
        let value = self
            .call(
                Method::POST,
                &format!("/v2/customers/{customer}/payments"),
                Some(&body),
                Some(&format!("opngw-{}-payment", invoice.id)),
            )
            .await?;
        Ok(Collection {
            reference: value["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or("Mollie answered without a payment id")?,
            hosted_url: value["_links"]["checkout"]["href"]
                .as_str()
                .map(str::to_owned),
        })
    }

    async fn webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        _now: i64,
    ) -> Result<WebhookEvents, WebhookError> {
        if let Some(secret) = &self.webhook_secret {
            let header = headers
                .get("x-mollie-signature")
                .and_then(|v| v.to_str().ok())
                .ok_or(WebhookError::Signature(
                    "the X-Mollie-Signature header is missing",
                ))?;
            verify_signature(secret, header, body).map_err(WebhookError::Signature)?;
        }
        let id = payment_id(body)
            .ok_or_else(|| WebhookError::Invalid("no Mollie payment id in the webhook".into()))?;
        // The body is never trusted: the payment is read back with the API key.
        let payment = self
            .call(Method::GET, &format!("/v2/payments/{id}"), None, None)
            .await
            .map_err(WebhookError::Unavailable)?;
        let status = payment["status"].as_str().unwrap_or_default().to_owned();
        let metadata = &payment["metadata"];
        let invoice = metadata["opngw_invoice"]
            .as_str()
            .and_then(|i| Uuid::parse_str(i).ok());
        let mut events = Vec::new();
        match status.as_str() {
            "paid" => {
                if metadata["purpose"] == "mandate"
                    && let Some(customer) = payment["customerId"].as_str()
                {
                    events.push(ProviderEvent::PaymentMethodReady {
                        customer: customer.to_owned(),
                    });
                }
                if let Some(invoice) = invoice {
                    events.push(ProviderEvent::InvoicePaid { invoice });
                    // A paid oneoff payment does not leave a mandate; a recurring one had one.
                }
            }
            "failed" | "canceled" | "expired" => {
                if let Some(invoice) = invoice {
                    events.push(ProviderEvent::InvoiceFailed { invoice });
                }
            }
            _ => {}
        }
        Ok(WebhookEvents {
            id: format!("{id}:{status}"),
            events,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_and_ids() {
        assert_eq!(amount(1), "0.01");
        assert_eq!(amount(1234), "12.34");
        assert_eq!(amount(100_000), "1000.00");
        assert_eq!(
            payment_id(b"id=tr_WDqYK6vllg").as_deref(),
            Some("tr_WDqYK6vllg")
        );
        assert_eq!(
            payment_id(br#"{"resource":"event","entityId":"tr_abc"}"#).as_deref(),
            Some("tr_abc")
        );
        assert_eq!(payment_id(b"id=../../v2/customers"), None);
        assert!(!reachable("http://localhost:3000/api/billing/webhook/x"));
        assert!(reachable(
            "https://console.example.com/api/billing/webhook/x"
        ));
    }

    #[test]
    fn signatures() {
        let body = b"id=tr_1";
        let header = sign("secret", body);
        assert_eq!(verify_signature("secret", &header, body), Ok(()));
        assert_eq!(
            verify_signature("secret", header.trim_start_matches("sha256="), body),
            Ok(())
        );
        assert!(verify_signature("other", &header, body).is_err());
        assert!(verify_signature("secret", "sha256=zz", body).is_err());
    }
}
