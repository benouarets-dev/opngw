//! User directories of tenants ("realms", M17, ADR-0048): people of the tenant's applications, the
//! applications that sign them in, and the rules for both.

pub mod attributes;
pub mod brand;
pub mod federation;
pub mod mail;
pub mod org;
pub mod password;
pub mod sso;
pub mod token;
pub mod totp;
pub mod zero_trust;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use self::brand::Branding;
use self::org::OrganizationMode;

/// Realms per tenant.
pub const MAX_REALMS: usize = 10;
/// Applications per realm.
pub const MAX_CLIENTS: usize = 50;
/// Redirect URIs per application.
const MAX_URIS: usize = 30;
/// API scopes per application.
const MAX_SCOPES: usize = 50;
/// Scopes with a meaning of their own.
pub const STANDARD_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

/// A user directory.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Realm {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Name, unique in the tenant (also among its token issuers).
    pub name: String,
    /// Host of the sign-in pages.
    pub domain: String,
    /// Issuer of its tokens.
    pub issuer: String,
    /// TXT record that proves the domain.
    pub record_name: String,
    /// Its value.
    pub record_value: String,
    /// When the domain was proven.
    #[serde(with = "time::serde::rfc3339::option")]
    pub domain_verified_at: Option<OffsetDateTime>,
    /// `aud` of access tokens.
    pub audience: String,
    /// Whether people can create accounts themselves.
    pub sign_up: bool,
    /// Whether passwords are offered next to passkeys.
    pub passwords: bool,
    /// Whether applications require sign-in with multiple factors.
    pub require_mfa: bool,
    /// Look of the sign-in pages.
    pub branding: Branding,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Whether a domain is for local development.
#[must_use]
pub fn is_localhost(domain: &str) -> bool {
    domain == "localhost" || domain.starts_with("localhost:")
}

/// Origin of a domain: https, except for local development.
#[must_use]
pub fn origin(domain: &str) -> String {
    if is_localhost(domain) {
        format!("http://{domain}")
    } else {
        format!("https://{domain}")
    }
}

/// A domain as entered, or `None`. `localhost[:port]` only if the installation allows it.
#[must_use]
pub fn normalize_domain(input: &str, allow_localhost: bool) -> Option<String> {
    let domain = input.trim().to_ascii_lowercase();
    if is_localhost(&domain) {
        let port_ok = domain
            .strip_prefix("localhost:")
            .is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p != 0));
        return (allow_localhost && port_ok).then_some(domain);
    }
    crate::domains::normalize(&domain)
}

/// Kind of an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum ClientKind {
    /// With a server that keeps a secret.
    Web,
    /// Runs in the browser, no secret.
    Spa,
    /// Runs on a device, no secret.
    Native,
    /// A service that acts for itself (client credentials), no people.
    Service,
}

impl ClientKind {
    /// Whether it authenticates with a secret.
    #[must_use]
    pub const fn confidential(self) -> bool {
        matches!(self, Self::Web | Self::Service)
    }
}

/// An application.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Client {
    /// `client_id`.
    pub id: Uuid,
    /// Realm.
    pub realm_id: Uuid,
    /// Name, shown on the sign-in pages.
    pub name: String,
    /// Kind.
    pub kind: ClientKind,
    /// Whether it has a secret.
    pub has_secret: bool,
    /// Where codes may be sent.
    pub redirect_uris: Vec<String>,
    /// Where people may be sent after signing out.
    pub logout_uris: Vec<String>,
    /// API scopes it may ask for.
    pub scopes: Vec<String>,
    /// Address of the application.
    pub home_url: Option<String>,
    /// Whether tokens are for an organization of the person.
    pub organizations: OrganizationMode,
    /// Look of the sign-in pages for this application (overrides the realm's).
    pub branding: Branding,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Settings of an application.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientInput {
    /// Name, shown on the sign-in pages.
    pub name: String,
    /// Kind; cannot be changed later.
    pub kind: ClientKind,
    /// Where codes may be sent (exact).
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Where people may be sent after signing out (exact).
    #[serde(default)]
    pub logout_uris: Vec<String>,
    /// API scopes it may ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Address of the application (for links back).
    #[serde(default)]
    pub home_url: Option<String>,
    /// Whether tokens are for an organization of the person.
    #[serde(default)]
    pub organizations: OrganizationMode,
}

/// Whether a host is the own device (RFC 8252 §7.3).
fn is_loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// A redirect or logout URI: https, http on the own device, or a private scheme of a native app
/// (`com.example.app:/callback`).
fn check_uri(uri: &str, kind: ClientKind) -> Result<String, String> {
    let parsed = Url::parse(uri.trim()).map_err(|_| format!("{uri:?} is not a URL"))?;
    if uri.len() > 2000 || parsed.fragment().is_some() || uri.contains('*') {
        return Err(format!("{uri:?} must be exact and without a fragment"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{uri:?} must not contain credentials"));
    }
    let ok = match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => is_loopback(&parsed),
        // Private-use schemes contain a dot (RFC 8252 §7.1), which rules out javascript:, data: …
        scheme => kind == ClientKind::Native && scheme.contains('.'),
    };
    if ok {
        Ok(uri.trim().to_owned())
    } else {
        Err(format!("{uri:?} must use https (http only on localhost)"))
    }
}

impl ClientInput {
    /// Checks and normalizes the settings.
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid setting.
    pub fn check(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() || self.name.chars().count() > 100 {
            return Err("name must have 1–100 characters".into());
        }
        if self.redirect_uris.len() > MAX_URIS || self.logout_uris.len() > MAX_URIS {
            return Err(format!("at most {MAX_URIS} URIs"));
        }
        for uris in [&mut self.redirect_uris, &mut self.logout_uris] {
            for uri in uris.iter_mut() {
                *uri = check_uri(uri, self.kind)?;
            }
            uris.sort_unstable();
            uris.dedup();
        }
        if self.kind == ClientKind::Service {
            if !self.redirect_uris.is_empty() || !self.logout_uris.is_empty() {
                return Err("services have no redirect URIs".into());
            }
            if self.organizations != OrganizationMode::None {
                return Err("services act for no organization".into());
            }
        } else if self.redirect_uris.is_empty() {
            return Err("at least one redirect URI".into());
        }
        self.scopes = self.scopes.iter().map(|s| s.trim().to_owned()).collect();
        self.scopes.sort_unstable();
        self.scopes.dedup();
        let scope_ok = |s: &String| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
                && !STANDARD_SCOPES.contains(&s.as_str())
        };
        if self.scopes.len() > MAX_SCOPES || !self.scopes.iter().all(scope_ok) {
            return Err(format!(
                "at most {MAX_SCOPES} API scopes without spaces, other than {}",
                STANDARD_SCOPES.join(", ")
            ));
        }
        self.home_url = match self.home_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(url) => Some(check_uri(url, ClientKind::Web)?),
        };
        Ok(())
    }
}

impl Client {
    /// Whether a redirect URI is registered. Native apps may use any port on the own device
    /// (RFC 8252 §7.3), everything else is compared exactly.
    #[must_use]
    pub fn allows_redirect(&self, uri: &str) -> bool {
        if self.redirect_uris.iter().any(|u| u == uri) {
            return true;
        }
        if self.kind != ClientKind::Native {
            return false;
        }
        let portless = |uri: &str| {
            let mut url = Url::parse(uri).ok()?;
            let device =
                url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
            (device && url.set_port(None).is_ok()).then(|| url.to_string())
        };
        portless(uri).is_some_and(|wanted| {
            self.redirect_uris
                .iter()
                .filter_map(|u| portless(u))
                .any(|u| u == wanted)
        })
    }

    /// Whether a page of this origin belongs to the application (CORS of browser applications).
    #[must_use]
    pub fn allows_origin(&self, origin: &str) -> bool {
        self.kind == ClientKind::Spa
            && self
                .redirect_uris
                .iter()
                .any(|u| Url::parse(u).is_ok_and(|u| u.origin().ascii_serialization() == origin))
    }

    /// The scopes that are granted of those asked for: the standard ones and the application's.
    #[must_use]
    pub fn grant(&self, requested: &str) -> Vec<String> {
        let mut granted: Vec<String> = Vec::new();
        for scope in requested.split_ascii_whitespace() {
            let known = STANDARD_SCOPES.contains(&scope) || self.scopes.iter().any(|s| s == scope);
            if known && !granted.iter().any(|g| g == scope) {
                granted.push(scope.to_owned());
            }
        }
        granted
    }
}

/// A person in a realm.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RealmUser {
    /// Id (`sub`).
    pub id: Uuid,
    /// Realm.
    pub realm_id: Uuid,
    /// Address (lower case).
    pub email: String,
    /// Whether the address was confirmed.
    pub email_verified: bool,
    /// Name.
    pub display_name: String,
    /// Whether a password is set.
    pub has_password: bool,
    /// Passkeys.
    pub passkeys: i64,
    /// Whether a password also needs a code of an authenticator app.
    pub totp: bool,
    /// Too many wrong passwords: no password sign-in until then.
    #[serde(with = "time::serde::rfc3339::option")]
    pub locked_until: Option<OffsetDateTime>,
    /// When the account was disabled.
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_at: Option<OffsetDateTime>,
    /// Last sign-in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_sign_in_at: Option<OffsetDateTime>,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// How a person proved who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum Method {
    /// Passkey with user verification.
    Passkey,
    /// Password.
    Password,
    /// Password and a second factor.
    PasswordTotp,
    /// An external OpenID provider.
    Federated,
    /// External OpenID and a local authenticator code.
    FederatedTotp,
    /// One-time recovery code.
    Recovery,
    /// The SSO connection of the person's organization (ADR-0109).
    Sso,
}

impl Method {
    /// Whether the sign-in verified multiple factors.
    #[must_use]
    pub const fn is_mfa(self) -> bool {
        matches!(
            self,
            Self::Passkey | Self::PasswordTotp | Self::FederatedTotp | Self::Sso
        )
    }

    /// `amr` values (RFC 8176).
    #[must_use]
    pub const fn amr(self) -> &'static [&'static str] {
        match self {
            Self::Passkey => &["hwk", "user", "mfa"],
            Self::Password => &["pwd"],
            Self::PasswordTotp => &["pwd", "otp", "mfa"],
            Self::Federated => &[],
            Self::FederatedTotp => &["otp", "mfa"],
            Self::Recovery => &["otp"],
            Self::Sso => &["fed"],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(kind: ClientKind, uris: &[&str]) -> Client {
        Client {
            id: Uuid::nil(),
            realm_id: Uuid::nil(),
            name: "App".into(),
            kind,
            has_secret: false,
            redirect_uris: uris.iter().map(|u| (*u).to_owned()).collect(),
            logout_uris: vec![],
            scopes: vec!["orders:read".into()],
            home_url: None,
            organizations: OrganizationMode::None,
            branding: Branding::default(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn redirects_are_exact() {
        let web = client(ClientKind::Web, &["https://app.example/cb"]);
        assert!(web.allows_redirect("https://app.example/cb"));
        for bad in [
            "https://app.example/cb/",
            "https://app.example/cb?x=1",
            "https://app.example.evil/cb",
            "http://app.example/cb",
        ] {
            assert!(!web.allows_redirect(bad), "{bad}");
        }
        let native = client(
            ClientKind::Native,
            &["http://127.0.0.1/cb", "com.example.app:/cb"],
        );
        assert!(native.allows_redirect("http://127.0.0.1:51234/cb"));
        assert!(native.allows_redirect("com.example.app:/cb"));
        assert!(!native.allows_redirect("http://127.0.0.1:51234/other"));
        assert!(!native.allows_redirect("http://localhost:51234/cb"));
        let web = client(ClientKind::Web, &["http://127.0.0.1:3000/cb"]);
        assert!(!web.allows_redirect("http://127.0.0.1:3001/cb"));
    }

    #[test]
    fn settings_are_checked() {
        let input = |kind, uri: &str| ClientInput {
            name: " App ".into(),
            kind,
            redirect_uris: vec![uri.into()],
            logout_uris: vec![],
            scopes: vec![],
            home_url: None,
            organizations: OrganizationMode::None,
        };
        assert!(
            input(ClientKind::Web, "https://app.example/cb")
                .check()
                .is_ok()
        );
        assert!(
            input(ClientKind::Web, "http://localhost:3000/cb")
                .check()
                .is_ok()
        );
        assert!(
            input(ClientKind::Native, "com.example.app:/cb")
                .check()
                .is_ok()
        );
        for (kind, bad) in [
            (ClientKind::Web, "http://app.example/cb"),
            (ClientKind::Web, "https://app.example/cb#x"),
            (ClientKind::Web, "https://*.example/cb"),
            (ClientKind::Web, "https://u:p@app.example/cb"),
            (ClientKind::Web, "javascript:alert(1)"),
            (ClientKind::Web, "com.example.app:/cb"),
            (ClientKind::Native, "javascript:alert(1)"),
            (ClientKind::Native, "data:text/html,x"),
            (ClientKind::Web, "/cb"),
            (ClientKind::Service, "https://app.example/cb"),
        ] {
            assert!(input(kind, bad).check().is_err(), "{bad}");
        }
        let mut scoped = input(ClientKind::Web, "https://app.example/cb");
        scoped.scopes = vec!["openid".into()];
        assert!(scoped.check().is_err());
    }

    #[test]
    fn scopes_are_limited_to_the_application() {
        let web = client(ClientKind::Web, &[]);
        assert_eq!(
            web.grant("openid orders:read orders:write email openid"),
            ["openid", "orders:read", "email"]
        );
    }

    #[test]
    fn domains() {
        assert_eq!(
            normalize_domain(" ID.Example.com ", false).as_deref(),
            Some("id.example.com")
        );
        assert_eq!(normalize_domain("localhost:3002", false), None);
        assert_eq!(
            normalize_domain("localhost:3002", true).as_deref(),
            Some("localhost:3002")
        );
        assert_eq!(normalize_domain("localhost:x", true), None);
        assert_eq!(
            normalize_domain("localhost.evil", true).as_deref(),
            Some("localhost.evil")
        );
        assert_eq!(origin("localhost:3002"), "http://localhost:3002");
        assert_eq!(origin("id.example.com"), "https://id.example.com");
    }
}
