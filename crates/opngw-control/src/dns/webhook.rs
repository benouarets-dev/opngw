//! Operator-approved webhooks (ADR-0018): DNS-01 only.
//!
//! `POST {url}/present` and `POST {url}/cleanup` with `{"fqdn": "_acme-challenge.example.com.",
//! "value": "…"}` (the body of lego's `httpreq` provider) and an optional bearer token. Webhooks
//! have no authenticated inventory contract, so the record methods of [`RecordProvider`] refuse.

use hyper::Method;
use serde_json::json;
use uuid::Uuid;

use super::{Client, ExternalRecord, ManagedMutationError, RecordProvider};

/// The calls of one provider.
pub(super) struct Api<'a> {
    client: &'a Client,
    /// Base URL without trailing `/`.
    url: &'a str,
    /// Bearer token (may be empty).
    token: &'a str,
}

impl<'a> Api<'a> {
    pub(super) const fn new(client: &'a Client, url: &'a str, token: &'a str) -> Self {
        Self { client, url, token }
    }
}

#[async_trait::async_trait]
impl RecordProvider for Api<'_> {
    async fn zone_for_name(&self, _name: &str) -> Result<String, String> {
        Err("this DNS provider cannot resolve zones".into())
    }

    async fn records_at(&self, _name: &str) -> Result<Vec<ExternalRecord>, String> {
        Err("this DNS provider cannot list records".into())
    }

    async fn ensure_managed_record(
        &self,
        _name: &str,
        _kind: &str,
        _content: &str,
        _priority: Option<u16>,
        _operation_id: Uuid,
        _sets: bool,
    ) -> Result<(String, String), String> {
        Err("this DNS provider cannot create managed records".into())
    }

    async fn mutate_managed_record(
        &self,
        _name: &str,
        _kind: &str,
        _old_content: &str,
        _desired: Option<&str>,
        _operation_id: Uuid,
        _zone_id: &str,
        _record_id: &str,
        _sets: bool,
    ) -> Result<(), ManagedMutationError> {
        Err(ManagedMutationError::Unavailable)
    }

    /// Webhooks return no reference; cleanup sends the name and value again.
    async fn present(&self, fqdn: &str, value: &str) -> Result<String, String> {
        let body = json!({ "fqdn": fqdn, "value": value });
        self.client
            .call(
                Method::POST,
                &format!("{}/present", self.url),
                self.token,
                Some(&body),
            )
            .await?;
        Ok(String::new())
    }

    async fn cleanup(&self, fqdn: &str, value: &str, _record: &str) -> Result<(), String> {
        let body = json!({ "fqdn": fqdn, "value": value });
        self.client
            .call(
                Method::POST,
                &format!("{}/cleanup", self.url),
                self.token,
                Some(&body),
            )
            .await?;
        Ok(())
    }
}
