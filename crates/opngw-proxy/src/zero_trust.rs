//! Identity-aware Zero Trust access (IAP) for internal web applications (M14, ADR-0112).
//!
//! Protects internal applications behind `opngw-gateway` with a cluster-verifiable signed Ed25519
//! session cookie (`opngw_zt`), policy checks (email, email domain, groups, roles, MFA, source
//! CIDR), browser sign-in through the user directory (`OpenID` Connect authorization code flow with
//! PKCE, `state` and `nonce` in a short-lived signed cookie), session revocation from the
//! snapshot, and signed `X-Opngw-Identity` forwarding.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_core::auth::{DirectorySignIn, IdentityKey, SessionRevocation, ZeroTrustRule};
use opngw_core::net::Network;
use opngw_identity::jwt::{JwkSet, decode, select_key, verify_signature};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::identity::{IdentitySigner, jwks};

/// Gateway Zero Trust session cookie name (stripped from upstream requests by `opngw_` prefix).
pub const COOKIE: &str = "opngw_zt";
/// Session exchange endpoint: verifies an OIDC/directory JWT and sets the signed `opngw_zt` cookie.
pub const SESSION_PATH: &str = "/.well-known/opngw/zt/session";
/// Logout endpoint: clears the `opngw_zt` cookie and redirects to `/`.
pub const LOGOUT_PATH: &str = "/.well-known/opngw/zt/logout";
/// Where the user directory sends the browser back with the authorization code.
pub const CALLBACK_PATH: &str = "/.well-known/opngw/zt/callback";
/// Short-lived cookie that binds a sign-in to the browser that started it (`state`, `nonce`, PKCE
/// verifier, return path); only sent to the callback.
pub const FLOW_COOKIE: &str = "opngw_zt_flow";
/// How long a started sign-in may take.
pub const FLOW_SECONDS: u64 = 600;
/// Scopes gateways ask the user directory for.
pub const SCOPE: &str = "openid email profile groups";
/// Token audience distinguishing Zero Trust cookies from challenge/waiting-room tokens.
const SESSION_AUD: &str = "opngw:zero_trust";
/// Audience of the sign-in flow cookie.
const FLOW_AUD: &str = "opngw:zero_trust_flow";

/// Verified visitor claims stored inside a signed `opngw_zt` session cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClaims {
    /// Subject (`sub`).
    pub sub: String,
    /// Optional email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Directory groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Directory / application roles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Whether the session satisfied multi-factor authentication.
    #[serde(default)]
    pub mfa: bool,
    /// Directory id that issued the original token.
    pub dir: String,
    /// Bound application host (prevents cross-app cookie replay).
    pub host: String,
    /// Issued at, Unix seconds (compared with revocations).
    #[serde(default)]
    pub iat: u64,
    /// Expiry as Unix seconds.
    pub exp: u64,
}

/// Extracts Zero Trust session claims from a verified OIDC/directory JWT payload.
#[must_use]
pub fn extract_claims(
    jwt_claims: &serde_json::Value,
    directory: &str,
    host: &str,
    exp: u64,
) -> SessionClaims {
    let sub = jwt_claims["sub"]
        .as_str()
        .or_else(|| jwt_claims["client_id"].as_str())
        .unwrap_or_default()
        .to_owned();
    let email = jwt_claims["email"].as_str().map(str::to_owned);
    let string_list = |field: &str| -> Vec<String> {
        jwt_claims[field].as_array().map_or_default(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
    };
    let groups = string_list("groups");
    let roles = string_list("roles");
    let amr_mfa = jwt_claims["amr"].as_array().is_some_and(|arr| {
        arr.iter().any(|v| {
            matches!(
                v.as_str(),
                Some("mfa" | "hwk" | "otp" | "totp" | "webauthn" | "fido")
            )
        })
    });
    let mfa = amr_mfa || jwt_claims["mfa"].as_bool().unwrap_or(false);
    SessionClaims {
        sub,
        email,
        groups,
        roles,
        mfa,
        dir: directory.to_owned(),
        host: host.to_owned(),
        iat: jwt_claims["iat"].as_u64().unwrap_or_default(),
        exp,
    }
}

/// Whether the directory ended the person's sessions after `claims` were issued (ADR-0112).
#[must_use]
pub fn revoked(revocations: &[SessionRevocation], claims: &SessionClaims) -> bool {
    revocations
        .iter()
        .any(|r| r.sub == claims.sub && claims.iat <= r.at)
}

/// Issues a cluster-verifiable signed Ed25519 JWS for `claims` (issued `now`).
#[must_use]
pub fn issue(signer: &IdentitySigner, claims: &SessionClaims, now: u64) -> String {
    signer.sign(&json!({
        "iss": opngw_identity::ISSUER,
        "aud": SESSION_AUD,
        "iat": now,
        "exp": claims.exp,
        "sub": claims.sub,
        "email": claims.email,
        "groups": claims.groups,
        "roles": claims.roles,
        "mfa": claims.mfa,
        "dir": claims.dir,
        "host": claims.host,
    }))
}

/// Verifies an `opngw_zt` cookie from a `Cookie` header against cluster identity keys.
#[must_use]
pub fn verify_cookie(
    cookie_header: &str,
    keys: &[IdentityKey],
    host: &str,
    directory: &str,
    now: u64,
) -> Option<SessionClaims> {
    let raw = extract_cookie(cookie_header, COOKIE)?;
    verify_token(raw, keys, host, directory, now)
}

/// Verifies a raw `opngw_zt` JWS token against cluster identity keys, host, directory, and expiry.
#[must_use]
pub fn verify_token(
    raw: &str,
    keys: &[IdentityKey],
    host: &str,
    directory: &str,
    now: u64,
) -> Option<SessionClaims> {
    let c = verified(raw, keys, SESSION_AUD)?;
    let valid = c["host"].as_str() == Some(host)
        && c["dir"].as_str() == Some(directory)
        && c["exp"].as_u64().is_some_and(|exp| now < exp);
    if !valid {
        return None;
    }
    serde_json::from_value(c).ok()
}

/// Claims of a JWS signed by a gateway of the cluster for `aud`.
fn verified(raw: &str, keys: &[IdentityKey], aud: &str) -> Option<serde_json::Value> {
    let set: JwkSet = serde_json::from_value(jwks(keys)).ok()?;
    let token = decode(raw.trim()).ok()?;
    if token.alg != "EdDSA" {
        return None;
    }
    verify_signature(&token, select_key(&set, token.kid.as_deref())?).ok()?;
    let c = token.claims();
    (c["iss"].as_str() == Some(opngw_identity::ISSUER) && c["aud"].as_str() == Some(aud))
        .then(|| c.clone())
}

/// A started sign-in, kept in the signed [`FLOW_COOKIE`] of the browser that started it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    /// `state` sent to the directory.
    pub state: String,
    /// `nonce` the ID token must carry.
    pub nonce: String,
    /// PKCE `code_verifier`.
    pub verifier: String,
    /// Local path to return to.
    pub to: String,
    /// Host of the protected application.
    pub host: String,
    /// Directory id.
    pub dir: String,
    /// Expiry as Unix seconds.
    pub exp: u64,
}

/// 32 random bytes, base64url.
fn random() -> String {
    let mut buf = [0u8; 32];
    // The system generator does not fail on supported platforms; an all-zero value would still be
    // bound to the signed cookie of this browser.
    let _ = SystemRandom::new().fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// PKCE S256 challenge of a verifier (RFC 7636 §4.2).
#[must_use]
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
}

/// The callback address on the application's host (always https: browsers reach applications
/// there).
#[must_use]
pub fn callback_uri(host: &str) -> String {
    format!("https://{host}{CALLBACK_PATH}")
}

/// Starts a sign-in at the user directory: the authorization request and the `Set-Cookie` value
/// of the flow cookie.
#[must_use]
pub fn start(
    signer: &IdentitySigner,
    sign_in: &DirectorySignIn,
    directory: &str,
    host: &str,
    return_to: &str,
    now: u64,
) -> (String, String) {
    let flow = Flow {
        state: random(),
        nonce: random(),
        verifier: random(),
        to: crate::challenge::return_path(return_to).to_owned(),
        host: host.to_owned(),
        dir: directory.to_owned(),
        exp: now + FLOW_SECONDS,
    };
    let redirect_uri = callback_uri(host);
    let code_challenge = challenge(&flow.verifier);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &sign_in.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", SCOPE)
        .append_pair("state", &flow.state)
        .append_pair("nonce", &flow.nonce)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    let base = &sign_in.authorization_endpoint;
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut claims = serde_json::to_value(&flow).unwrap_or_default();
    if let Some(object) = claims.as_object_mut() {
        object.insert("iss".into(), opngw_identity::ISSUER.into());
        object.insert("aud".into(), FLOW_AUD.into());
        object.insert("iat".into(), now.into());
    }
    let cookie = format!(
        "{FLOW_COOKIE}={}; Path={CALLBACK_PATH}; HttpOnly; Secure; SameSite=Lax; Max-Age={FLOW_SECONDS}",
        signer.sign(&claims)
    );
    (format!("{base}{sep}{query}"), cookie)
}

/// The started sign-in of this browser for `host` and `directory`, if it is genuine and current.
#[must_use]
pub fn verify_flow(
    cookie_header: &str,
    keys: &[IdentityKey],
    host: &str,
    directory: &str,
    now: u64,
) -> Option<Flow> {
    let raw = extract_cookie(cookie_header, FLOW_COOKIE)?;
    let flow: Flow = serde_json::from_value(verified(raw, keys, FLOW_AUD)?).ok()?;
    (flow.host == host && flow.dir == directory && now < flow.exp).then_some(flow)
}

/// Exchanges an authorization code at the directory's token endpoint (public client, PKCE) and
/// returns the ID token.
///
/// # Errors
///
/// Returns why the exchange failed (endpoint not allowed, transport, status, answer).
pub async fn exchange(
    client: &crate::auth::introspect::PostClient,
    sign_in: &DirectorySignIn,
    code: &str,
    flow: &Flow,
) -> Result<String, String> {
    use http_body_util::{BodyExt, Full, Limited};

    if !opngw_core::auth::endpoint_ok(&sign_in.token_endpoint) {
        return Err("token endpoint is neither https nor on the own device".into());
    }
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &callback_uri(&flow.host))
        .append_pair("client_id", &sign_in.client_id)
        .append_pair("code_verifier", &flow.verifier)
        .finish();
    let request = http::Request::post(&sign_in.token_endpoint)
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(http::header::ACCEPT, "application/json")
        .body(Full::new(bytes::Bytes::from(form)))
        .map_err(|e| e.to_string())?;
    let response = tokio::time::timeout(EXCHANGE_TIMEOUT, client.request(request))
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let status = response.status();
    let body = Limited::new(response.into_body(), 64 * 1024)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    if !status.is_success() {
        return Err(format!("status {status}"));
    }
    let answer: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    answer["id_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "no id_token in the answer".into())
}

/// How long a code exchange may take.
const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether two secrets are equal, in time independent of where they differ.
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// `Set-Cookie` value that removes the flow cookie.
#[must_use]
pub fn clear_flow_cookie() -> String {
    format!("{FLOW_COOKIE}=; Path={CALLBACK_PATH}; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
}

/// Evaluates a `ZeroTrustRule` policy against the client IP and verified session claims.
///
/// # Errors
///
/// Returns a machine-readable denial reason (`cidr_denied`, `mfa_required`, `email_denied`,
/// `group_denied`, `role_denied`).
pub fn evaluate_policy(
    rule: &ZeroTrustRule,
    peer: IpAddr,
    claims: &SessionClaims,
) -> Result<(), &'static str> {
    if !rule.allowed_cidrs.is_empty() && !Network::any_contains(&rule.allowed_cidrs, peer) {
        return Err("cidr_denied");
    }
    if rule.require_mfa && !claims.mfa {
        return Err("mfa_required");
    }
    if !rule.emails.is_empty() || !rule.email_domains.is_empty() {
        let email = claims
            .email
            .as_deref()
            .map(str::to_ascii_lowercase)
            .ok_or("email_denied")?;
        let exact_ok = rule
            .emails
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&email));
        let domain_ok = email.rsplit_once('@').is_some_and(|(_, dom)| {
            rule.email_domains
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(dom))
        });
        if !exact_ok && !domain_ok {
            return Err("email_denied");
        }
    }
    if !rule.groups.is_empty() && !rule.groups.iter().any(|g| claims.groups.contains(g)) {
        return Err("group_denied");
    }
    if !rule.roles.is_empty() && !rule.roles.iter().any(|r| claims.roles.contains(r)) {
        return Err("role_denied");
    }
    Ok(())
}

/// Formats the `Set-Cookie` header for a signed Zero Trust session.
#[must_use]
pub fn set_cookie(token: &str, ttl_seconds: u32) -> String {
    format!("{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={ttl_seconds}")
}

/// Formats the `Set-Cookie` header that clears the Zero Trust session cookie.
#[must_use]
pub fn clear_cookie() -> String {
    format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
}

/// Redirect of unauthenticated browsers to the route's own sign-in page (`login_url`), which posts
/// a directory token to [`SESSION_PATH`]; `redirect_uri` carries the local return path.
#[must_use]
pub fn login_redirect(rule: &ZeroTrustRule, return_to: &str) -> Option<String> {
    let base = rule.login_url.as_ref()?;
    let safe_return = crate::challenge::return_path(return_to);
    let encoded: String = url::form_urlencoded::byte_serialize(safe_return.as_bytes()).collect();
    let sep = if base.contains('?') { '&' } else { '?' };
    Some(format!("{base}{sep}redirect_uri={encoded}"))
}

fn extract_cookie<'h>(header: &'h str, cookie: &str) -> Option<&'h str> {
    header.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        (name.trim() == cookie && !value.trim().is_empty()).then_some(value.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn session_signs_verifies_and_rejects_cross_host_replay() {
        let signer = IdentitySigner::ephemeral().unwrap();
        let keys = vec![signer.public_key().clone()];
        let claims = SessionClaims {
            sub: "u-1".into(),
            email: Some("alice@acme.example".into()),
            groups: vec!["engineering".into()],
            roles: vec!["admin".into()],
            mfa: true,
            dir: "dir-1".into(),
            host: "grafana.internal.example".into(),
            iat: 1_000,
            exp: 2_000,
        };
        let token = issue(&signer, &claims, 1_000);
        let header = format!("other=1; {COOKIE}={token}");
        let verified = verify_cookie(&header, &keys, "grafana.internal.example", "dir-1", 1_500)
            .expect("valid session");
        assert_eq!(verified.sub, "u-1");
        assert_eq!(verified.email.as_deref(), Some("alice@acme.example"));
        assert!(verify_cookie(&header, &keys, "other.internal.example", "dir-1", 1_500).is_none());
        assert!(
            verify_cookie(&header, &keys, "grafana.internal.example", "dir-2", 1_500).is_none()
        );
        assert!(
            verify_cookie(&header, &keys, "grafana.internal.example", "dir-1", 2_000).is_none()
        );
    }

    #[test]
    fn policy_enforces_cidr_mfa_email_domain_groups_and_roles() {
        let rule = ZeroTrustRule {
            directory: "dir-1".into(),
            emails: vec!["ceo@partner.example".into()],
            email_domains: vec!["acme.example".into()],
            groups: vec!["sre".into(), "engineering".into()],
            roles: vec!["operator".into()],
            allowed_cidrs: vec![Network::from_str("10.0.0.0/8").unwrap()],
            require_mfa: true,
            session_ttl_seconds: 3_600,
            login_url: Some("https://id.acme.example/login".into()),
        };
        let mut claims = SessionClaims {
            sub: "u-1".into(),
            email: Some("alice@acme.example".into()),
            groups: vec!["engineering".into()],
            roles: vec!["operator".into()],
            mfa: true,
            dir: "dir-1".into(),
            host: "app.internal".into(),
            iat: 1_000,
            exp: 2_000,
        };
        let corp_ip: IpAddr = "10.1.2.3".parse().unwrap();
        let ext_ip: IpAddr = "203.0.113.5".parse().unwrap();

        assert!(evaluate_policy(&rule, corp_ip, &claims).is_ok());
        assert_eq!(evaluate_policy(&rule, ext_ip, &claims), Err("cidr_denied"));

        claims.mfa = false;
        assert_eq!(
            evaluate_policy(&rule, corp_ip, &claims),
            Err("mfa_required")
        );
        claims.mfa = true;

        claims.email = Some("intruder@evil.example".into());
        assert_eq!(
            evaluate_policy(&rule, corp_ip, &claims),
            Err("email_denied")
        );
        claims.email = Some("ceo@partner.example".into());
        assert!(evaluate_policy(&rule, corp_ip, &claims).is_ok());

        claims.groups = vec!["marketing".into()];
        assert_eq!(
            evaluate_policy(&rule, corp_ip, &claims),
            Err("group_denied")
        );
        claims.groups = vec!["sre".into()];
        claims.roles = vec!["viewer".into()];
        assert_eq!(evaluate_policy(&rule, corp_ip, &claims), Err("role_denied"));

        let redir = login_redirect(&rule, "/dash?tab=1").unwrap();
        assert_eq!(
            redir,
            "https://id.acme.example/login?redirect_uri=%2Fdash%3Ftab%3D1"
        );
    }
}
