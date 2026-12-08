//! Who a realtime connection is (ADR-0170 §1, §2): the environment its public key names, and
//! the claims of its token. Accepted are an access token of one of the environment's user
//! directories (a `kind: oidc` resource's directory and client, ADR-0048) and a **changes
//! token** the application's backend mints with its `realtime` binding (HS256 under a key
//! derived from the installation's realtime master, `aud: realtime-changes`, bound to the
//! environment and its token version, at most one hour). Without a token the claims are `{}`
//! (`anon`). API keys, operator sessions and identity headers are never accepted.
//!
//! A token is checked when it arrives and again every [`super::RECHECK_MS`]: a directory token
//! ends when its person is disabled, revoked, or its session and refresh family are gone; a
//! changes token ends when the environment's token version passes it. Expiry is the hub's
//! business (before every send).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_identity::jwt::{self, JwkSet};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::subscribers::Claims;
use crate::api::AppState;
use crate::store::RealtimeChangeKey;

/// `aud` of changes tokens.
pub const AUDIENCE: &str = "realtime-changes";
/// Default lifetime of a changes token in seconds (§1: 10 min).
pub const TOKEN_TTL: i64 = 600;
/// Longest lifetime of a changes token in seconds (§1: 1 h).
pub const MAX_TOKEN_TTL: i64 = 3600;
/// Shortest lifetime of a changes token in seconds.
pub const MIN_TOKEN_TTL: i64 = 10;
/// Largest claims object of a changes token, as JSON.
pub const MAX_CLAIMS_BYTES: usize = 4096;
/// Prefix of public keys.
pub const PUBLIC_KEY_PREFIX: &str = "rtpk_";

/// The environment a connection's public key names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    pub tenant: Uuid,
    pub application: Uuid,
    pub environment: String,
    pub public_key: String,
}

impl From<&RealtimeChangeKey> for Environment {
    fn from(key: &RealtimeChangeKey) -> Self {
        Self {
            tenant: key.tenant_id,
            application: key.application_id,
            environment: key.environment.clone(),
            public_key: key.public_key.clone(),
        }
    }
}

/// What a connection's token was, for its rechecks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// No token.
    Anon,
    /// An access token of a user directory: its person, session and issue time.
    Directory {
        realm: Uuid,
        user: Uuid,
        sid: String,
        iat: i64,
    },
    /// A changes token of the environment's token version `version`.
    Changes { version: i64 },
}

/// A connection's claims and where they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub claims: Claims,
    pub credential: Credential,
}

impl Identity {
    /// No token: `{}`.
    #[must_use]
    pub fn anon() -> Self {
        Self {
            claims: Claims::anon(),
            credential: Credential::Anon,
        }
    }

    /// The subject shown in the connections list.
    #[must_use]
    pub fn subject(&self) -> Option<String> {
        self.claims.sub().map(str::to_owned)
    }
}

/// What a changes token says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangesToken {
    pub aud: String,
    /// The application and environment it is bound to.
    pub app: Uuid,
    pub env: String,
    /// The environment's token version when it was issued.
    pub ver: i64,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    /// The claims the subscriber's checks run with.
    pub claims: Map<String, Value>,
}

fn key(master: &[u8]) -> hmac::Key {
    let derived = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, master),
        b"opngw-realtime-changes",
    );
    hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref())
}

/// A changes token: a JWT signed with HS256 under a key derived from the installation's
/// realtime master (a key of its own, not the participant tokens').
#[must_use]
pub fn sign(master: &[u8], token: &ChangesToken) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(token).unwrap_or_default());
    let signed = format!("{header}.{body}");
    let mac = hmac::sign(&key(master), signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()))
}

/// The body of a changes token with a valid signature, `alg: HS256`, our audience and `exp`
/// after `now` (Unix seconds).
#[must_use]
pub fn verify(master: &[u8], token: &str, now: i64) -> Option<ChangesToken> {
    let (signed, mac) = token.rsplit_once('.')?;
    let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
    hmac::verify(&key(master), signed.as_bytes(), &mac).ok()?;
    let (header, body) = signed.split_once('.')?;
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if header["alg"] != "HS256" {
        return None;
    }
    let token: ChangesToken = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
    (token.aud == AUDIENCE && token.exp > now).then_some(token)
}

/// Checks the claims and lifetime a backend asks a changes token for.
///
/// # Errors
///
/// Claims that are not an object or too large, or a lifetime outside 10 s to 1 h.
pub fn changes_request(
    claims: &Value,
    ttl: Option<i64>,
) -> Result<(Map<String, Value>, i64), String> {
    let claims = match claims {
        Value::Null => Map::new(),
        Value::Object(map) => map.clone(),
        _ => return Err("claims must be a JSON object".into()),
    };
    if Value::Object(claims.clone()).to_string().len() > MAX_CLAIMS_BYTES {
        return Err(format!(
            "claims are at most {MAX_CLAIMS_BYTES} bytes of JSON"
        ));
    }
    let ttl = ttl.unwrap_or(TOKEN_TTL);
    if !(MIN_TOKEN_TTL..=MAX_TOKEN_TTL).contains(&ttl) {
        return Err(format!("ttl is {MIN_TOKEN_TTL} to {MAX_TOKEN_TTL} seconds"));
    }
    Ok((claims, ttl))
}

/// A changes token of `key`'s environment for `claims`, valid for `ttl` seconds from `now`.
#[must_use]
pub fn changes_token(
    master: &[u8],
    key: &RealtimeChangeKey,
    claims: Map<String, Value>,
    (now, ttl): (i64, i64),
) -> (String, i64) {
    let exp = now + ttl;
    let token = ChangesToken {
        aud: AUDIENCE.into(),
        app: key.application_id,
        env: key.environment.clone(),
        ver: key.token_version,
        iat: now,
        exp,
        jti: Uuid::now_v7().to_string(),
        claims,
    };
    (sign(master, &token), exp)
}

/// A new public key: `rtpk_` and 32 random hex digits.
///
/// # Errors
///
/// The system has no randomness.
pub fn new_public_key() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| "no randomness".to_owned())?;
    Ok(bytes
        .iter()
        .fold(PUBLIC_KEY_PREFIX.to_owned(), |mut out, b| {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
            out
        }))
}

/// The realtime public key of an environment, created on first use.
///
/// # Errors
///
/// A store failure, or no randomness.
pub async fn environment_key(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
) -> Result<RealtimeChangeKey, String> {
    if let Some(key) = state
        .runners
        .realtime_change_key(application, environment)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(key);
    }
    let key = RealtimeChangeKey {
        tenant_id: tenant,
        application_id: application,
        environment: environment.to_owned(),
        public_key: new_public_key()?,
        token_version: 1,
        created_at: crate::clock::now(),
        rotated_at: None,
    };
    state
        .runners
        .ensure_realtime_change_key(&key)
        .await
        .map_err(|e| e.to_string())
}

/// The directories and clients of the environment's sign-in resources (`kind: oidc`) as its
/// live deployment binds them.
async fn directories(
    state: &AppState,
    env: &Environment,
) -> Result<Vec<(crate::realm::Realm, Uuid)>, String> {
    let fail = |e: &dyn std::fmt::Display| e.to_string();
    let Some(live) = state
        .hosting
        .live_app_deployment(env.application, &env.environment)
        .await
        .map_err(|e| fail(&e))?
    else {
        return Ok(Vec::new());
    };
    let Ok(manifest) = opngw_core::manifest::parse(&live.manifest) else {
        return Ok(Vec::new());
    };
    let variables: Vec<(String, String)> = state
        .hosting
        .app_variables(env.application)
        .await
        .map_err(|e| fail(&e))?
        .into_iter()
        .filter(|(e, ..)| *e == env.environment)
        .map(|(_, name, value)| (name, value))
        .collect();
    let bound = |name: String| {
        variables
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| Uuid::parse_str(v).ok())
    };
    let mut out = Vec::new();
    for (resource, spec) in &manifest.resources {
        if spec.sign_in.is_none() {
            continue;
        }
        let (Some(realm), Some(client)) = (
            bound(format!("{resource}-directory-id")),
            bound(format!("{resource}-client-id")),
        ) else {
            continue;
        };
        if let Some(realm) = state
            .realms
            .realm(realm)
            .await
            .map_err(|e| fail(&e))?
            .filter(|r| r.tenant_id == env.tenant)
        {
            out.push((realm, client));
        }
    }
    Ok(out)
}

/// The claims of a directory person as ADR-0129 §2 builds them for an OAuth identity: no
/// personal claims, `exp` kept outside (see [`Claims::with_exp`]).
fn directory_claims(env: &Environment, token: &Value) -> Map<String, Value> {
    let scopes: Vec<&str> = token["scope"]
        .as_str()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect();
    let claims = json!({
        "sub": token["sub"],
        "role": "authenticated",
        "iss": token["iss"],
        "auth_method": "oauth",
        "tenant": env.tenant,
        "scopes": scopes,
        "client_id": token["client_id"],
    });
    claims.as_object().cloned().unwrap_or_default()
}

/// The identity of `token` for a connection to `env` at `now_ms` (the hub's clock); no token,
/// an empty one or the public key itself (supabase-js sends its key until someone signs in) is
/// `anon`.
///
/// # Errors
///
/// The token is not accepted, with a reason the client may see.
pub async fn authenticate(
    state: &AppState,
    env: &Environment,
    token: Option<&str>,
    now_ms: i64,
) -> Result<Identity, String> {
    let token = token.map(str::trim).filter(|t| !t.is_empty());
    let Some(token) = token.filter(|t| *t != env.public_key) else {
        return Ok(Identity::anon());
    };
    let now = now_ms.div_euclid(1000);
    let refused = || "the access token is not valid for this environment".to_owned();
    let decoded = jwt::decode(token).map_err(|_| refused())?;
    if decoded.alg == "HS256" {
        let master = crate::api::realtime::master(state)
            .await
            .map_err(|e| e.message().to_owned())?;
        let body = verify(&master, token, now).ok_or_else(refused)?;
        if body.app != env.application || body.env != env.environment {
            return Err(refused());
        }
        let current = state
            .runners
            .realtime_change_key(env.application, &env.environment)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(refused)?;
        if body.ver < current.token_version {
            return Err("the changes token was revoked".into());
        }
        return Ok(Identity {
            claims: Claims::with_exp(&body.claims, Some(body.exp)),
            credential: Credential::Changes { version: body.ver },
        });
    }
    for (realm, client) in directories(state, env).await? {
        let keys: Vec<Value> = state
            .realms
            .realm_keys(realm.id)
            .await
            .map_err(|e| e.to_string())?
            .iter()
            .map(|k| k.public.jwk())
            .collect();
        let Ok(keys) = serde_json::from_value::<JwkSet>(json!({ "keys": keys })) else {
            continue;
        };
        let Some(key) = jwt::select_key(&keys, decoded.kid.as_deref()) else {
            continue;
        };
        if jwt::verify_signature(&decoded, key).is_err() {
            continue;
        }
        let Ok(validated) = jwt::validate_claims(
            &decoded,
            &realm.issuer,
            std::slice::from_ref(&realm.audience),
            u64::try_from(now).unwrap_or_default(),
        ) else {
            return Err(refused());
        };
        let claims = decoded.claims();
        let exp = claims["exp"].as_i64().unwrap_or_default();
        // An access token (ID tokens carry no client_id) of the resource's own client, of a
        // person (with a session), not expired by our clock.
        let user = validated
            .subject
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        let (Some(user), Some(sid)) = (user, claims["sid"].as_str()) else {
            return Err(refused());
        };
        if validated.client_id.as_deref() != Some(client.to_string().as_str()) || exp <= now {
            return Err(refused());
        }
        let credential = Credential::Directory {
            realm: realm.id,
            user,
            sid: sid.to_owned(),
            iat: claims["iat"].as_i64().unwrap_or_default(),
        };
        let identity = Identity {
            claims: Claims::with_exp(&directory_claims(env, claims), Some(exp)),
            credential,
        };
        if let Some(code) = recheck(state, env, &identity).await? {
            return Err(format!("the access token was revoked ({code})"));
        }
        return Ok(identity);
    }
    Err(refused())
}

/// Checks a connection's identity again (§2): a code why it ends (`token_revoked`), none while
/// it is good.
///
/// # Errors
///
/// A store failure: nothing was decided.
pub async fn recheck(
    state: &AppState,
    env: &Environment,
    identity: &Identity,
) -> Result<Option<&'static str>, String> {
    match &identity.credential {
        Credential::Anon => Ok(None),
        Credential::Changes { version } => {
            let current = state
                .runners
                .realtime_change_key(env.application, &env.environment)
                .await
                .map_err(|e| e.to_string())?;
            Ok(match current {
                Some(k) if k.token_version <= *version => None,
                _ => Some("token_revoked"),
            })
        }
        Credential::Directory {
            realm,
            user,
            sid,
            iat,
        } => {
            let active = state
                .realms
                .realm_token_active((*realm, *user), (sid, *iat), crate::clock::now())
                .await
                .map_err(|e| e.to_string())?;
            Ok((!active).then_some("token_revoked"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RealtimeChangeKey {
        RealtimeChangeKey {
            tenant_id: Uuid::nil(),
            application_id: Uuid::from_u128(7),
            environment: "production".into(),
            public_key: "rtpk_x".into(),
            token_version: 3,
            created_at: crate::clock::now(),
            rotated_at: None,
        }
    }

    #[test]
    fn changes_tokens_verify_bind_and_expire() {
        let claims = json!({ "sub": "u1", "role": "authenticated" });
        let (claims, ttl) = changes_request(&claims, None).unwrap();
        assert_eq!(ttl, TOKEN_TTL);
        let (token, exp) = changes_token(&[1; 32], &key(), claims.clone(), (1_000, ttl));
        assert_eq!(exp, 1_600);
        let body = verify(&[1; 32], &token, 1_599).unwrap();
        assert_eq!(
            (body.app, body.ver, body.claims),
            (Uuid::from_u128(7), 3, claims)
        );
        assert!(verify(&[1; 32], &token, 1_600).is_none(), "expired");
        assert!(verify(&[2; 32], &token, 1_000).is_none(), "another master");
        // A participant token of the same master is not a changes token.
        let kit = crate::kit::token(
            &[1; 32],
            &crate::kit::Claims {
                app: "a".into(),
                tenant: "t".into(),
                meeting: "m".into(),
                participant: "p".into(),
                version: 1,
                exp: 9_999,
            },
        );
        assert!(verify(&[1; 32], &kit, 1_000).is_none());
        let mut parts: Vec<&str> = token.split('.').collect();
        let other = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        parts[0] = &other;
        assert!(verify(&[1; 32], &parts.join("."), 1_000).is_none());
    }

    #[test]
    fn changes_requests_are_bounded() {
        assert!(changes_request(&json!([1]), None).is_err());
        assert!(changes_request(&json!({}), Some(MAX_TOKEN_TTL + 1)).is_err());
        assert!(changes_request(&json!({}), Some(5)).is_err());
        let big = json!({ "x": "a".repeat(MAX_CLAIMS_BYTES) });
        assert!(changes_request(&big, None).is_err());
        assert_eq!(
            changes_request(&Value::Null, Some(60)),
            Ok((Map::new(), 60))
        );
    }

    #[test]
    fn public_keys_look_alike() {
        let k = new_public_key().unwrap();
        assert!(k.starts_with(PUBLIC_KEY_PREFIX) && k.len() == 37, "{k}");
        assert_ne!(k, new_public_key().unwrap());
    }
}
