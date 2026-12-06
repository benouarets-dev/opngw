//! Bucket policies and signed URLs (ADR-0127 addendum), modelled on Cloudflare R2 and S3: which
//! keys a public bucket serves to anyone (`public_prefixes`), which signed URLs the control plane
//! issues (methods, prefixes, longest lifetime) and the bucket's CORS rule for browsers, applied
//! on its public hosts and on the S3 endpoint (presigned uploads from a page).
//!
//! Signed URLs are `SigV4` query signatures (S3's presigned URLs) with the bucket's **signing key**:
//! derived from the installation's seed, the bucket and a generation, write-capable and limited
//! to the bucket. Raising the generation (`…/signed-urls/revoke`) replaces the key, so every URL
//! issued before stops working at once.

use opngw_core::transform::CorsConfig;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Longest lifetime of a signed URL (the `SigV4` limit, as on S3 and R2): 7 days.
pub const MAX_SIGNED_SECONDS: u32 = 604_800;
/// Most prefixes per list.
pub const MAX_PREFIXES: usize = 100;
/// Methods a signed URL can carry.
pub const SIGNED_METHODS: [&str; 4] = ["GET", "HEAD", "PUT", "DELETE"];

/// A bucket's access policy. Every field has a default, so `{}` is the policy of a bucket that
/// never had one: public hosts serve every key, signed URLs for every method and key up to
/// 7 days, no CORS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketPolicy {
    /// Keys the bucket's managed URL and custom domains serve (`GET`, `HEAD`); other keys answer
    /// 404 there. Empty: every key (while the bucket is public at all).
    #[serde(default)]
    pub public_prefixes: Vec<String>,
    #[serde(default)]
    pub signed_urls: SignedUrlPolicy,
    /// Cross-origin access for browsers, on the public hosts (reads only) and the S3 endpoint
    /// (signed URLs and `SigV4` requests from a page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<BucketCors>,
}

/// Which signed URLs may be issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedUrlPolicy {
    /// Off: no signed URLs, and the bucket's signing key is withdrawn from the storage nodes.
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// `GET`, `HEAD`, `PUT` and/or `DELETE` (default all four).
    #[serde(default = "all_methods")]
    pub methods: Vec<String>,
    /// Keys signed URLs may name; empty: every key.
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// Longest lifetime in seconds (1–604 800, default 604 800).
    #[serde(default = "max_seconds")]
    pub max_expires_seconds: u32,
}

impl Default for SignedUrlPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            methods: all_methods(),
            prefixes: Vec::new(),
            max_expires_seconds: MAX_SIGNED_SECONDS,
        }
    }
}

/// A CORS rule as R2 states one (`AllowedOrigins`, `AllowedMethods`, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketCors {
    /// `https://app.example.com`, `https://*.example.com` or `*`.
    pub allowed_origins: Vec<String>,
    /// `GET`, `HEAD`, `PUT`, `POST` and/or `DELETE` (default `GET`, `HEAD`).
    #[serde(default = "read_methods")]
    pub allowed_methods: Vec<String>,
    /// Request headers beyond the safelisted ones; `*` for any.
    #[serde(default)]
    pub allowed_headers: Vec<String>,
    /// Response headers scripts may read (e.g. `ETag`).
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// How long browsers cache a preflight (0–86 400 s, default 3600).
    #[serde(default = "max_age")]
    pub max_age_seconds: u32,
}

const fn enabled() -> bool {
    true
}
fn all_methods() -> Vec<String> {
    SIGNED_METHODS.map(str::to_owned).to_vec()
}
fn read_methods() -> Vec<String> {
    vec!["GET".into(), "HEAD".into()]
}
const fn max_seconds() -> u32 {
    MAX_SIGNED_SECONDS
}
const fn max_age() -> u32 {
    3600
}

fn check_prefixes(what: &str, prefixes: &[String]) -> Result<(), String> {
    if prefixes.len() > MAX_PREFIXES {
        return Err(format!("{what}: at most {MAX_PREFIXES} prefixes"));
    }
    if let Some(bad) = prefixes
        .iter()
        .find(|p| p.is_empty() || p.len() > 1024 || p.chars().any(char::is_control))
    {
        return Err(format!(
            "{what}: {bad:?} must have 1–1024 bytes without control characters"
        ));
    }
    Ok(())
}

impl BucketPolicy {
    /// Reads a stored policy; an unreadable one counts as the defaults (it was checked when it
    /// was stored).
    #[must_use]
    pub fn parse(text: Option<&str>) -> Self {
        text.and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or_default()
    }

    /// Checks the policy as the API takes it.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn validate(&self) -> Result<(), String> {
        check_prefixes("public_prefixes", &self.public_prefixes)?;
        check_prefixes("signed_urls.prefixes", &self.signed_urls.prefixes)?;
        if self.signed_urls.methods.is_empty()
            || self
                .signed_urls
                .methods
                .iter()
                .any(|m| !SIGNED_METHODS.contains(&m.as_str()))
        {
            return Err("signed_urls.methods: one or more of GET, HEAD, PUT, DELETE".into());
        }
        if !(1..=MAX_SIGNED_SECONDS).contains(&self.signed_urls.max_expires_seconds) {
            return Err(format!(
                "signed_urls.max_expires_seconds: 1–{MAX_SIGNED_SECONDS}"
            ));
        }
        if let Some(cors) = &self.cors {
            if let Some(bad) = cors
                .allowed_methods
                .iter()
                .find(|m| !["GET", "HEAD", "PUT", "POST", "DELETE"].contains(&m.as_str()))
            {
                return Err(format!(
                    "cors.allowed_methods: {bad:?} is not one of GET, HEAD, PUT, POST, DELETE"
                ));
            }
            if cors.max_age_seconds > 86_400 {
                return Err("cors.max_age_seconds: 0–86400".into());
            }
        }
        if let Some(cors) = self.s3_cors() {
            opngw_core::transform::validate_cors(&cors)?;
        }
        Ok(())
    }

    /// The CORS rule on the S3 endpoint, as the gateways take it.
    #[must_use]
    pub fn s3_cors(&self) -> Option<CorsConfig> {
        let cors = self.cors.as_ref()?;
        Some(CorsConfig {
            origins: cors.allowed_origins.clone(),
            methods: cors.allowed_methods.clone(),
            headers: cors.allowed_headers.clone(),
            expose_headers: cors.expose_headers.clone(),
            credentials: false,
            max_age_seconds: cors.max_age_seconds,
        })
    }

    /// The CORS rule on the public hosts, which serve only reads.
    #[must_use]
    pub fn public_cors(&self) -> Option<CorsConfig> {
        let mut cors = self.s3_cors()?;
        cors.methods.retain(|m| m == "GET" || m == "HEAD");
        (!cors.methods.is_empty()).then_some(cors)
    }

    /// Whether a signed URL for `method` on `key` valid for `seconds` may be issued.
    ///
    /// # Errors
    ///
    /// Returns why not.
    pub fn allows_signed(&self, method: &str, key: &str, seconds: u32) -> Result<(), String> {
        let signed = &self.signed_urls;
        if !signed.enabled {
            return Err("the bucket's policy allows no signed URLs".into());
        }
        if !signed.methods.iter().any(|m| m == method) {
            return Err(format!(
                "the bucket's policy allows no signed {method} URLs"
            ));
        }
        if !signed.prefixes.is_empty() && !signed.prefixes.iter().any(|p| key.starts_with(p)) {
            return Err("the key is outside the prefixes the bucket's policy signs".into());
        }
        if seconds == 0 || seconds > signed.max_expires_seconds {
            return Err(format!(
                "expires_seconds is 1 to {} for this bucket",
                signed.max_expires_seconds
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_policy_is_the_default() {
        let policy: BucketPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(policy, BucketPolicy::default());
        assert_eq!(BucketPolicy::parse(None), BucketPolicy::default());
        assert_eq!(
            BucketPolicy::parse(Some("not json")),
            BucketPolicy::default()
        );
        assert!(policy.validate().is_ok());
        assert!(policy.allows_signed("PUT", "a/b", 3600).is_ok());
        assert!(
            policy
                .allows_signed("PUT", "a/b", MAX_SIGNED_SECONDS + 1)
                .is_err()
        );
        assert_eq!(policy.public_cors(), None);
    }

    #[test]
    fn signed_urls_follow_methods_prefixes_and_lifetime() {
        let policy: BucketPolicy = serde_json::from_value(serde_json::json!({
            "signed_urls": { "methods": ["PUT"], "prefixes": ["uploads/"], "max_expires_seconds": 900 }
        }))
        .unwrap();
        assert!(policy.validate().is_ok());
        assert!(policy.allows_signed("PUT", "uploads/a.png", 900).is_ok());
        assert!(policy.allows_signed("GET", "uploads/a.png", 60).is_err());
        assert!(policy.allows_signed("PUT", "other/a.png", 60).is_err());
        assert!(policy.allows_signed("PUT", "uploads/a.png", 901).is_err());
        let off: BucketPolicy =
            serde_json::from_value(serde_json::json!({ "signed_urls": { "enabled": false } }))
                .unwrap();
        assert!(off.allows_signed("GET", "a", 60).is_err());
    }

    #[test]
    fn cors_rules_are_checked_and_split() {
        let policy: BucketPolicy = serde_json::from_value(serde_json::json!({
            "cors": { "allowed_origins": ["https://app.example.com"],
                      "allowed_methods": ["GET", "PUT"], "allowed_headers": ["content-type"],
                      "expose_headers": ["etag"] }
        }))
        .unwrap();
        assert!(policy.validate().is_ok());
        assert_eq!(policy.s3_cors().unwrap().methods, ["GET", "PUT"]);
        assert_eq!(policy.public_cors().unwrap().methods, ["GET"]);
        let upload_only: BucketPolicy = serde_json::from_value(serde_json::json!({
            "cors": { "allowed_origins": ["*"], "allowed_methods": ["PUT"] }
        }))
        .unwrap();
        assert!(upload_only.validate().is_ok());
        assert_eq!(upload_only.public_cors(), None);
        for bad in [
            serde_json::json!({ "cors": { "allowed_origins": [] } }),
            serde_json::json!({ "cors": { "allowed_origins": ["*"], "allowed_methods": ["PATCH"] } }),
            serde_json::json!({ "cors": { "allowed_origins": ["app.example.com"] } }),
            serde_json::json!({ "public_prefixes": [""] }),
            serde_json::json!({ "signed_urls": { "methods": [] } }),
            serde_json::json!({ "signed_urls": { "max_expires_seconds": 0 } }),
        ] {
            let policy: BucketPolicy = serde_json::from_value(bad.clone()).unwrap();
            assert!(policy.validate().is_err(), "{bad}");
        }
    }
}
