//! Stripe (ADR-0110 §4): customers, Checkout Sessions in setup mode, the billing customer portal,
//! invoices charged automatically, and signed webhooks (`Stripe-Signature`).

use async_trait::async_trait;
use axum::http::HeaderMap;
use hyper::Method;
use serde_json::Value;
use uuid::Uuid;

use super::http::{Client, Payload};
use super::{
    Collection, CustomerInput, HostedRequest, PaymentProvider, PaymentProviderKind, ProviderEvent,
    WebhookError, WebhookEvents,
};
use crate::store::Invoice;

/// Accepted age of a webhook signature (Stripe's default tolerance).
pub const TOLERANCE_SECS: i64 = 300;

/// Stripe with a secret key.
#[derive(Debug)]
pub struct Stripe {
    api: String,
    key: String,
    webhook_secret: Option<String>,
    http: Client,
}

impl Stripe {
    /// `api`: `https://api.stripe.com` or a test server.
    #[must_use]
    pub fn new(api: &str, key: String, webhook_secret: Option<String>, http: Client) -> Self {
        Self {
            api: api.trim_end_matches('/').to_owned(),
            key,
            webhook_secret,
            http,
        }
    }

    async fn post(
        &self,
        path: &str,
        fields: &[(String, String)],
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        self.http
            .call(
                Method::POST,
                &format!("{}{path}", self.api),
                &self.key,
                Payload::Form(fields),
                idempotency_key,
            )
            .await
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        self.http
            .call(
                Method::GET,
                &format!("{}{path}", self.api),
                &self.key,
                Payload::None,
                None,
            )
            .await
    }
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn string(value: &Value, what: &str) -> Result<String, String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("Stripe answered without {what}"))
}

fn hex(bytes: &str) -> Option<Vec<u8>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            bytes
                .get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect()
}

/// Checks a `Stripe-Signature` header (`t=<unix>,v1=<hex>[,v1=…]`): HMAC-SHA256 of
/// `"{t}.{body}"` with the endpoint's signing secret, and `t` within [`TOLERANCE_SECS`] of `now`.
///
/// # Errors
///
/// Names what is wrong (missing, malformed, stale or not matching).
pub fn verify_signature(
    secret: &str,
    header: &str,
    body: &[u8],
    now: i64,
) -> Result<(), &'static str> {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", t)) => timestamp = t.parse::<i64>().ok(),
            Some(("v1", sig)) => signatures.push(sig),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or("the signature has no timestamp")?;
    if signatures.is_empty() {
        return Err("the signature has no v1 value");
    }
    if (now - timestamp).abs() > TOLERANCE_SECS {
        return Err("the signature is too old");
    }
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let valid = signatures.iter().any(|sig| {
        hex(sig).is_some_and(|expected| ring::hmac::verify(&key, &signed, &expected).is_ok())
    });
    if valid {
        Ok(())
    } else {
        Err("the signature does not match")
    }
}

/// Signs `body` like Stripe (for tests and the documentation's examples).
#[must_use]
pub fn sign(secret: &str, body: &[u8], timestamp: i64) -> String {
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, &signed);
    format!("t={timestamp},v1={}", super::hex(tag.as_ref()))
}

fn invoice_id(object: &Value) -> Option<Uuid> {
    object["metadata"]["opngw_invoice"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
}

#[async_trait]
impl PaymentProvider for Stripe {
    fn kind(&self) -> PaymentProviderKind {
        PaymentProviderKind::Stripe
    }

    async fn create_customer(&self, customer: &CustomerInput<'_>) -> Result<String, String> {
        let org = customer.organization.to_string();
        let value = self
            .post(
                "/v1/customers",
                &pairs(&[
                    ("name", customer.name),
                    ("metadata[opngw_organization]", &org),
                ]),
                Some(&format!("opngw-customer-{org}")),
            )
            .await?;
        string(&value["id"], "a customer id")
    }

    async fn checkout(&self, request: &HostedRequest<'_>) -> Result<String, String> {
        let org = request.organization.to_string();
        let currency = request.currency.to_ascii_lowercase();
        let value = self
            .post(
                "/v1/checkout/sessions",
                &pairs(&[
                    ("mode", "setup"),
                    ("customer", request.customer),
                    ("currency", &currency),
                    ("success_url", request.return_url),
                    ("cancel_url", request.return_url),
                    ("metadata[opngw_organization]", &org),
                ]),
                None,
            )
            .await?;
        string(&value["url"], "a checkout URL")
    }

    async fn portal(&self, request: &HostedRequest<'_>) -> Result<String, String> {
        let value = self
            .post(
                "/v1/billing_portal/sessions",
                &pairs(&[
                    ("customer", request.customer),
                    ("return_url", request.return_url),
                ]),
                None,
            )
            .await?;
        string(&value["url"], "a portal URL")
    }

    async fn collect(
        &self,
        invoice: &Invoice,
        customer: &str,
        _mandate: bool,
        request: &HostedRequest<'_>,
    ) -> Result<Collection, String> {
        let id = invoice.id.to_string();
        let currency = request.currency.to_ascii_lowercase();
        let created = self
            .post(
                "/v1/invoices",
                &pairs(&[
                    ("customer", customer),
                    ("collection_method", "charge_automatically"),
                    ("auto_advance", "true"),
                    ("currency", &currency),
                    ("description", &invoice.number),
                    ("pending_invoice_items_behavior", "exclude"),
                    ("metadata[opngw_invoice]", &id),
                ]),
                Some(&format!("opngw-{id}-invoice")),
            )
            .await?;
        let stripe_id = string(&created["id"], "an invoice id")?;
        for (index, line) in invoice.lines.iter().enumerate() {
            let amount = line.amount_cents.to_string();
            self.post(
                "/v1/invoiceitems",
                &pairs(&[
                    ("customer", customer),
                    ("invoice", &stripe_id),
                    ("amount", &amount),
                    ("currency", &currency),
                    ("description", &line.description),
                ]),
                Some(&format!("opngw-{id}-item-{index}")),
            )
            .await?;
        }
        let finalized = self
            .post(
                &format!("/v1/invoices/{stripe_id}/finalize"),
                &[],
                Some(&format!("opngw-{id}-finalize")),
            )
            .await?;
        Ok(Collection {
            reference: stripe_id,
            hosted_url: finalized["hosted_invoice_url"].as_str().map(str::to_owned),
        })
    }

    async fn webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: i64,
    ) -> Result<WebhookEvents, WebhookError> {
        let secret = self
            .webhook_secret
            .as_deref()
            .ok_or(WebhookError::Signature(
                "no webhook signing secret is configured",
            ))?;
        let header = headers
            .get("stripe-signature")
            .and_then(|v| v.to_str().ok())
            .ok_or(WebhookError::Signature(
                "the Stripe-Signature header is missing",
            ))?;
        verify_signature(secret, header, body, now).map_err(WebhookError::Signature)?;
        let event: Value = serde_json::from_slice(body)
            .map_err(|e| WebhookError::Invalid(format!("not a Stripe event: {e}")))?;
        let id = event["id"]
            .as_str()
            .ok_or_else(|| WebhookError::Invalid("the event has no id".into()))?
            .to_owned();
        let object = &event["data"]["object"];
        let events = match event["type"].as_str().unwrap_or_default() {
            "checkout.session.completed" if object["mode"] == "setup" => {
                let customer =
                    string(&object["customer"], "a customer").map_err(WebhookError::Invalid)?;
                // The payment method of the setup becomes the default for invoices.
                if let Some(intent) = object["setup_intent"].as_str() {
                    let intent = self
                        .get(&format!("/v1/setup_intents/{intent}"))
                        .await
                        .map_err(WebhookError::Unavailable)?;
                    if let Some(method) = intent["payment_method"].as_str() {
                        self.post(
                            &format!("/v1/customers/{customer}"),
                            &pairs(&[("invoice_settings[default_payment_method]", method)]),
                            None,
                        )
                        .await
                        .map_err(WebhookError::Unavailable)?;
                    }
                }
                vec![ProviderEvent::PaymentMethodReady { customer }]
            }
            "invoice.paid" => invoice_id(object)
                .map(|invoice| ProviderEvent::InvoicePaid { invoice })
                .into_iter()
                .collect(),
            "invoice.payment_failed" => invoice_id(object)
                .map(|invoice| ProviderEvent::InvoiceFailed { invoice })
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        Ok(WebhookEvents { id, events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        let body = br#"{"id":"evt_1"}"#;
        let header = sign("whsec_test", body, 1_000);
        assert_eq!(verify_signature("whsec_test", &header, body, 1_100), Ok(()));
        assert_eq!(
            verify_signature("whsec_other", &header, body, 1_100),
            Err("the signature does not match")
        );
        assert_eq!(
            verify_signature("whsec_test", &header, b"{}", 1_100),
            Err("the signature does not match")
        );
        assert_eq!(
            verify_signature("whsec_test", &header, body, 1_000 + TOLERANCE_SECS + 1),
            Err("the signature is too old")
        );
        // A rolled secret: any of several v1 values may match.
        let both = format!("{header},v1=00ff");
        assert_eq!(verify_signature("whsec_test", &both, body, 1_000), Ok(()));
        assert!(verify_signature("whsec_test", "v1=abc", body, 1_000).is_err());
    }
}
