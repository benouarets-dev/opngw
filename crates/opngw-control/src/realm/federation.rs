//! External OpenID Connect providers trusted by individual directories.

use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::sso::OidcConfig;

/// Public configuration of an upstream provider. The client secret is write-only.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Provider {
    /// Provider ID within the directory.
    pub id: Uuid,
    /// Name of the sign-in option.
    pub name: String,
    /// Exact issuer returned by OIDC discovery.
    pub issuer: String,
    /// Client ID registered at the upstream.
    pub client_id: String,
    /// Whether this provider can create new accounts when directory sign-up is enabled.
    pub sign_up: bool,
}

impl Provider {
    /// Parameters for the reusable OIDC client.
    #[must_use]
    pub fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            scopes: vec!["profile".into(), "email".into()],
            groups_claim: "groups".into(),
        }
    }
}

/// Verified subject bound to a directory user.
#[derive(Debug, Serialize, ToSchema)]
pub struct Link {
    /// Configured provider.
    pub provider: Uuid,
    /// Stable upstream `sub` claim.
    pub subject: String,
}
