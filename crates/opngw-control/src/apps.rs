//! The mobile apps (ADR-0078, ADR-0163): one-time codes of the browser sign-in (PKCE), stored
//! notifications and the content-free push that announces them.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::AppState;
use crate::auth::{Token, hash_token};
use crate::clock;
use crate::config::PushConfig;
use crate::domain::Surface;
use crate::store::AppLoginStore;

/// How long a sign-in code may be redeemed.
const CODE_TTL: time::Duration = time::Duration::minutes(2);
/// Pending codes at most (codes are cheap to ask for; the memory is not).
const MAX_CODES: usize = 1000;

/// Events the apps can be notified about.
pub const EVENTS: [&str; 4] = [
    "deployment_failed",
    "certificate_expiring",
    "security_event",
    "mfa_challenge",
];

/// A sign-in the person approved in the console, waiting for the app to redeem it.
#[derive(Debug)]
struct Pending {
    user: Uuid,
    surface: Surface,
    challenge: String,
    label: String,
    expires_at: OffsetDateTime,
}

/// What a redeemed code stands for.
#[derive(Debug)]
pub struct Approved {
    /// The person who approved it.
    pub user: Uuid,
    /// The surface whose console approved it; the app session is valid only there.
    pub surface: Surface,
    /// Device name.
    pub label: String,
}

/// Why a code cannot be redeemed.
#[derive(Debug, PartialEq, Eq)]
pub enum RedeemError {
    /// Unknown, used or expired.
    UnknownCode,
    /// The verifier does not match the challenge.
    WrongVerifier,
}

/// One-time codes of the app sign-in, kept in memory.
#[derive(Debug, Default)]
pub struct Codes {
    pending: Mutex<HashMap<Vec<u8>, Pending>>,
}

impl Codes {
    /// Hands out a code for an approved sign-in; `None` while too many are pending.
    #[allow(clippy::missing_panics_doc)]
    pub fn issue(
        &self,
        user: Uuid,
        surface: Surface,
        challenge: String,
        label: String,
    ) -> Option<String> {
        let now = clock::now();
        #[allow(clippy::unwrap_used)] // a poisoned lock means a panic elsewhere already
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| p.expires_at > now);
        if pending.len() >= MAX_CODES {
            return None;
        }
        let code = Token::generate();
        pending.insert(
            code.hash,
            Pending {
                user,
                surface,
                challenge,
                label,
                expires_at: now + CODE_TTL,
            },
        );
        Some(code.secret)
    }

    /// Redeems a code once with the PKCE verifier (S256).
    ///
    /// # Errors
    ///
    /// Fails if the code is unknown, used or expired, or the verifier does not match; a wrong
    /// verifier uses the code up as well.
    #[allow(clippy::missing_panics_doc)]
    pub fn redeem(&self, code: &str, verifier: &str) -> Result<Approved, RedeemError> {
        #[allow(clippy::unwrap_used)]
        let pending = self.pending.lock().unwrap().remove(&hash_token(code));
        let pending = pending
            .filter(|p| p.expires_at > clock::now())
            .ok_or(RedeemError::UnknownCode)?;
        let computed = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        if !crate::auth::secrets_equal(&computed, &pending.challenge) {
            return Err(RedeemError::WrongVerifier);
        }
        Ok(Approved {
            user: pending.user,
            surface: pending.surface,
            label: pending.label,
        })
    }
}

/// A notification.
#[derive(Debug, Clone)]
pub struct Message {
    /// Title.
    pub title: String,
    /// Text.
    pub body: String,
    /// Where the app opens it: `tenant`, and `application` / `deployment` if it is about one.
    pub data: BTreeMap<&'static str, String>,
}

#[derive(Serialize)]
struct ExpoMessage<'a> {
    to: &'a str,
    title: &'static str,
    body: &'static str,
    data: serde_json::Value,
    sound: &'static str,
    #[serde(rename = "mutableContent")]
    mutable_content: bool,
}

#[derive(Deserialize)]
struct ExpoAnswer {
    #[serde(default)]
    data: Vec<ExpoTicket>,
}

#[derive(Deserialize)]
struct ExpoTicket {
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    details: Option<ExpoDetails>,
}

#[derive(Deserialize)]
struct ExpoDetails {
    #[serde(default)]
    error: Option<String>,
}

/// Stores notification contents for the app sessions that asked for an event and wakes their
/// devices with the content-free push (ADR-0163 §3): APNs directly, the relay, or the deprecated
/// Expo push service, whichever each device registered with.
#[derive(Debug)]
pub struct Push {
    config: PushConfig,
    enabled: bool,
    endpoint: String,
    access_token: Option<String>,
    store: Arc<dyn AppLoginStore>,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
    apns: Option<crate::push::apns::Apns>,
    relay: crate::push::relay::Relay,
    live: crate::push::live::Limiter,
}

/// Messages per request (the Expo push service accepts 100).
const BATCH: usize = 100;
const TIMEOUT: Duration = Duration::from_secs(15);
/// Stored notification contents are kept this long (the apps read the last ten minutes).
const KEEP_NOTIFICATIONS: time::Duration = time::Duration::days(1);
/// The apps get the notifications of this period.
pub const NOTIFICATION_WINDOW: time::Duration = time::Duration::minutes(10);

impl Push {
    /// A sender with the `[push]` settings.
    ///
    /// # Errors
    ///
    /// Fails if the Expo access token cannot be read.
    pub fn new(config: &PushConfig, store: Arc<dyn AppLoginStore>) -> Result<Self, String> {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        let key_file = config
            .relay
            .installation_key_file
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("push-relay.key"));
        Ok(Self {
            config: config.clone(),
            enabled: config.effective_provider() != crate::config::PushProvider::None,
            endpoint: config.endpoint.to_string(),
            access_token: config.access_token()?,
            store,
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
            apns: config.apns.clone().map(crate::push::apns::Apns::new),
            relay: crate::push::relay::Relay::new(&config.relay_url(), key_file),
            live: crate::push::live::Limiter::default(),
        })
    }

    /// The provider new registrations use (ADR-0163 §3).
    #[must_use]
    pub fn provider(&self) -> crate::config::PushProvider {
        self.config.effective_provider()
    }

    /// The installation id at the relay (`relay` provider); `None` if the relay cannot be reached.
    pub async fn relay_installation(&self) -> Option<String> {
        match self.relay.installation().await {
            Ok(id) => Some(id),
            Err(e) => {
                tracing::warn!(error = %e, "push relay installation unavailable");
                None
            }
        }
    }

    /// The relay URL without a trailing slash.
    #[must_use]
    pub fn relay_url(&self) -> String {
        self.config.relay_url()
    }

    /// Sends a Live Activity event to one device (ADR-0163 addendum "Live Activity"): APNs with
    /// `apns-push-type: liveactivity`, or the relay with the token's kind. Skipped (`Ok`) when
    /// push is off or the token is over its rate limit.
    ///
    /// # Errors
    ///
    /// Fails if the device cannot be reached.
    pub async fn live(
        &self,
        target: &crate::store::LiveTarget,
        event: &crate::push::live::LiveEvent<'_>,
    ) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !self
            .live
            .allow(&target.token, event, std::time::Instant::now())
        {
            tracing::warn!(login = %target.login, "live activity push over its rate limit");
            return Ok(());
        }
        match target.provider.as_str() {
            "apns" => {
                let Some(apns) = &self.apns else {
                    return Err("no [push.apns] for a Live Activity".into());
                };
                let Some(bundle) = &target.bundle_id else {
                    return Err("an APNs registration without a bundle id".into());
                };
                let payload = crate::push::live::apns_payload(event, clock::now());
                apns.send_payload(
                    &target.token,
                    target.environment.as_deref(),
                    &format!("{bundle}.push-type.liveactivity"),
                    "liveactivity",
                    Bytes::from(payload.to_string()),
                )
                .await
                .map(|_| ())
            }
            "relay" => self
                .relay
                .push(&crate::push::live::relay_body(&target.token, event))
                .await
                .map(|_| ()),
            other => Err(format!("no Live Activities through {other}")),
        }
    }

    /// The APNs sender, with `[push.apns]`.
    #[must_use]
    pub const fn apns(&self) -> Option<&crate::push::apns::Apns> {
        self.apns.as_ref()
    }

    /// Notifies, in the background, every app sign-in of the tenant's people that asked for
    /// `event`.
    pub fn notify(self: &Arc<Self>, tenant: Uuid, event: &'static str, message: Message) {
        let push = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(error) = push.send(tenant, event, &message).await {
                tracing::warn!(%tenant, event, error, "push notification not sent");
            }
        });
    }

    /// Notifies, in the background, every app sign-in of one person that asked for `event`.
    pub fn notify_user(self: &Arc<Self>, user: Uuid, event: &'static str, message: Message) {
        let push = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(error) = push.send_user(user, event, &message).await {
                tracing::warn!(%user, event, error, "push notification not sent");
            }
        });
    }

    /// Stores and sends `message` now; see [`Push::notify`].
    ///
    /// # Errors
    ///
    /// Fails if the recipients cannot be read or the push service cannot be reached.
    pub async fn send(&self, tenant: Uuid, event: &str, message: &Message) -> Result<(), String> {
        let targets = self
            .store
            .push_targets(tenant)
            .await
            .map_err(|e| e.to_string())?;
        self.deliver_to(targets, event, message).await
    }

    /// Stores and sends `message` to one person's app sign-ins now; see [`Push::notify_user`].
    ///
    /// # Errors
    ///
    /// Fails if the recipients cannot be read or the push service cannot be reached.
    pub async fn send_user(
        &self,
        user: Uuid,
        event: &str,
        message: &Message,
    ) -> Result<(), String> {
        let targets = self
            .store
            .user_push_targets(user)
            .await
            .map_err(|e| e.to_string())?;
        self.deliver_to(targets, event, message).await
    }

    async fn deliver_to(
        &self,
        targets: Vec<crate::store::PushTarget>,
        event: &str,
        message: &Message,
    ) -> Result<(), String> {
        let targets: Vec<_> = targets
            .into_iter()
            .filter(|t| t.events.iter().any(|e| e == event))
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        let now = clock::now();
        let data = serde_json::Value::Object(
            message
                .data
                .iter()
                .map(|(k, v)| ((*k).to_owned(), serde_json::Value::String(v.clone())))
                .collect(),
        );
        let stored: Vec<_> = targets
            .iter()
            .map(|t| crate::store::AppNotification {
                id: Uuid::now_v7(),
                app_login: t.login,
                category: event.to_owned(),
                title: message.title.clone(),
                body: message.body.clone(),
                data: data.clone(),
                created_at: now,
            })
            .collect();
        self.store
            .add_app_notifications(&stored, now - KEEP_NOTIFICATIONS)
            .await
            .map_err(|e| e.to_string())?;
        if !self.enabled {
            return Ok(());
        }
        let mut expo = Vec::new();
        let mut errors = Vec::new();
        for registration in targets.into_iter().filter_map(|t| t.push) {
            let outcome = match registration.provider.as_str() {
                "apns" => match (&self.apns, registration.bundle_id.as_deref()) {
                    (Some(apns), Some(topic)) => {
                        apns.send(
                            &registration.token,
                            registration.environment.as_deref(),
                            topic,
                        )
                        .await
                    }
                    _ => Err("APNs registration without [push.apns] or bundle id".to_owned()),
                },
                "relay" => self.relay.send(&registration.token).await,
                _ => {
                    expo.push(registration.token);
                    continue;
                }
            };
            match outcome {
                Ok(crate::push::Delivery::Delivered) => {}
                Ok(crate::push::Delivery::Gone) => self
                    .store
                    .clear_push_token(&registration.token)
                    .await
                    .map_err(|e| e.to_string())?,
                Err(error) => errors.push(error),
            }
        }
        expo.sort();
        expo.dedup();
        for chunk in expo.chunks(BATCH) {
            if let Err(error) = self.deliver_expo(chunk).await {
                errors.push(error);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            errors.dedup();
            Err(errors.join("; "))
        }
    }

    async fn deliver_expo(&self, tokens: &[String]) -> Result<(), String> {
        let body: Vec<ExpoMessage<'_>> = tokens
            .iter()
            .map(|to| ExpoMessage {
                to,
                title: "opngw",
                body: "New activity",
                data: serde_json::json!({}),
                sound: "default",
                mutable_content: true,
            })
            .collect();
        let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let mut request = Request::post(&self.endpoint)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = &self.access_token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        let (status, bytes) = tokio::time::timeout(TIMEOUT, async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), 1024 * 1024)
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok::<_, String>((status, bytes))
        })
        .await
        .map_err(|_| "the push service did not answer in time".to_owned())??;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).into_owned();
            return Err(format!("HTTP {status}: {text}"));
        }
        let answer: ExpoAnswer = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        // Tickets come in the order of the messages.
        for (token, ticket) in tokens.iter().zip(answer.data) {
            if ticket.status == "ok" {
                continue;
            }
            let code = ticket.details.and_then(|d| d.error);
            if code.as_deref() == Some("DeviceNotRegistered") {
                self.store
                    .clear_push_token(token)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                tracing::warn!(
                    error = code.as_deref().unwrap_or_default(),
                    message = ticket.message.as_deref().unwrap_or_default(),
                    "push notification rejected"
                );
            }
        }
        Ok(())
    }
}

/// The app's state shared by both surfaces: pending sign-in codes and the push sender.
#[derive(Debug)]
pub struct Apps {
    /// Persistence of the app sign-ins.
    pub store: Arc<dyn AppLoginStore>,
    /// Pending sign-in codes.
    pub codes: Codes,
    /// Pending device logins of the command line tool and the docker CLI (ADR-0089), shared by
    /// the API and the registry listener.
    pub devices: crate::cli_login::Devices,
    /// Push notifications.
    pub push: Arc<Push>,
    /// Origin of the platform console, for the discovery document (ADR-0163 §1).
    pub platform_origin: Option<String>,
    /// Sign-in requests answered in the apps (ADR-0163 §4).
    pub mfa: Arc<dyn crate::store::MfaStore>,
    /// Platform admins and organization owners and admins must connect an app (`[mfa]`).
    pub mfa_required: bool,
}

impl Apps {
    /// The app state with the `[push]` settings.
    ///
    /// # Errors
    ///
    /// Fails if the push access token cannot be read.
    pub fn new<S>(store: Arc<S>, push: &PushConfig) -> Result<Self, String>
    where
        S: AppLoginStore + crate::store::MfaStore + 'static,
    {
        let mfa: Arc<dyn crate::store::MfaStore> = store.clone();
        let store: Arc<dyn AppLoginStore> = store;
        Ok(Self {
            push: Arc::new(Push::new(push, Arc::clone(&store))?),
            store,
            codes: Codes::default(),
            devices: crate::cli_login::Devices::default(),
            platform_origin: None,
            mfa,
            mfa_required: true,
        })
    }

    /// Whether admins must connect an app (`[mfa] required_for_admins`).
    #[must_use]
    pub const fn with_mfa_required(mut self, required: bool) -> Self {
        self.mfa_required = required;
        self
    }

    /// Names the platform console's origin in the discovery document.
    #[must_use]
    pub fn with_platform_origin(mut self, origin: String) -> Self {
        self.platform_origin = Some(origin);
        self
    }
}

/// Days before expiry a public certificate is reported.
const CERTIFICATE_DAYS: i64 = 14;
/// How often the job looks for new security events.
const SECURITY_TICK: Duration = Duration::from_secs(300);
/// How often certificates are checked (every twelfth security tick: hourly).
const CERTIFICATE_EVERY: u32 = 12;
/// At most one security summary per tenant in this time.
const SECURITY_QUIET: time::Duration = time::Duration::hours(1);

/// Notifies about expiring certificates (hourly, once a day per certificate) and new security
/// events (a summary per tenant at most hourly) until `stop` changes.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let push = Arc::clone(&state.apps.push);
    // Events from before the start are not news.
    let mut cursor = state.apps.store.last_security_event().await.unwrap_or(0);
    let mut waiting: HashMap<Uuid, i64> = HashMap::new();
    let mut last_summary: HashMap<Uuid, OffsetDateTime> = HashMap::new();
    let mut reported: HashMap<Uuid, time::Date> = HashMap::new();
    let mut tick = 0u32;
    loop {
        if tick.is_multiple_of(CERTIFICATE_EVERY) {
            certificates(&state, &push, &mut reported).await;
        }
        tick = tick.wrapping_add(1);
        match state.apps.store.security_events_since(cursor).await {
            Ok(counts) => {
                for (tenant, count, last) in counts {
                    *waiting.entry(tenant).or_default() += count;
                    cursor = cursor.max(last);
                }
            }
            Err(err) => tracing::error!(error = %err, "cannot read security events"),
        }
        let now = clock::now();
        waiting.retain(|tenant, count| {
            if last_summary
                .get(tenant)
                .is_some_and(|at| now - *at < SECURITY_QUIET)
            {
                return true;
            }
            last_summary.insert(*tenant, now);
            push.notify(
                *tenant,
                "security_event",
                Message {
                    title: "Security events".into(),
                    body: format!("{count} new security event(s) on the firewall"),
                    data: BTreeMap::from([("tenant", tenant.to_string())]),
                },
            );
            false
        });
        tokio::select! {
            () = tokio::time::sleep(SECURITY_TICK) => {}
            _ = stop.changed() => return,
        }
    }
}

async fn certificates(
    state: &AppState,
    push: &Arc<Push>,
    reported: &mut HashMap<Uuid, time::Date>,
) {
    let certs = match state.acme.public_certs().await {
        Ok(certs) => certs,
        Err(err) => {
            tracing::error!(error = %err, "cannot read certificates");
            return;
        }
    };
    let now = clock::now();
    let today = now.date();
    reported.retain(|_, day| *day == today);
    for cert in certs {
        let (Some(tenant), Some(not_after)) = (cert.tenant_id, cert.not_after) else {
            continue;
        };
        if cert.status != "valid"
            || not_after - now > time::Duration::days(CERTIFICATE_DAYS)
            || reported.contains_key(&cert.id)
        {
            continue;
        }
        reported.insert(cert.id, today);
        let days = (not_after - now).whole_days().max(0);
        let host = cert.hosts.first().cloned().unwrap_or_default();
        push.notify(
            tenant,
            "certificate_expiring",
            Message {
                title: "Certificate expiring".into(),
                body: format!("The certificate of {host} expires in {days} day(s)"),
                data: BTreeMap::from([("tenant", tenant.to_string())]),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
    }

    #[test]
    fn a_code_is_redeemed_once_with_its_verifier() {
        let codes = Codes::default();
        let user = Uuid::now_v7();
        let code = codes
            .issue(user, Surface::Tenant, challenge("verifier"), "Phone".into())
            .unwrap();
        assert_eq!(
            codes.redeem(&code, "other").unwrap_err(),
            RedeemError::WrongVerifier
        );
        // A wrong verifier used the code up.
        assert_eq!(
            codes.redeem(&code, "verifier").unwrap_err(),
            RedeemError::UnknownCode
        );
        let code = codes
            .issue(user, Surface::Tenant, challenge("verifier"), "Phone".into())
            .unwrap();
        let approved = codes.redeem(&code, "verifier").unwrap();
        assert_eq!((approved.user, approved.label.as_str()), (user, "Phone"));
        assert_eq!(
            codes.redeem(&code, "verifier").unwrap_err(),
            RedeemError::UnknownCode
        );
    }
}

fn random_below(rng: &ring::rand::SystemRandom, n: u32) -> u32 {
    use ring::rand::SecureRandom;
    // Rejection sampling: no bias for the small ranges used here.
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let mut bytes = [0u8; 4];
        if rng.fill(&mut bytes).is_err() {
            continue;
        }
        let value = u32::from_le_bytes(bytes);
        if value < limit {
            return value % n;
        }
    }
}

/// Number matching (ADR-0163): the number a screen shows (10-99) and the three numbers the app
/// offers, it and two other distinct ones in random order.
#[must_use]
pub fn number_choice() -> (i64, Vec<i64>) {
    let rng = ring::rand::SystemRandom::new();
    let pick = |rng: &ring::rand::SystemRandom| i64::from(10 + random_below(rng, 90));
    let number = pick(&rng);
    let mut numbers = vec![number];
    while numbers.len() < 3 {
        let other = pick(&rng);
        if !numbers.contains(&other) {
            numbers.push(other);
        }
    }
    for i in (1..numbers.len()).rev() {
        let j = random_below(&rng, u32::try_from(i + 1).unwrap_or(1)) as usize;
        numbers.swap(i, j);
    }
    (number, numbers)
}

#[cfg(test)]
mod number_tests {
    #[test]
    fn three_distinct_two_digit_numbers_with_the_shown_one() {
        for _ in 0..200 {
            let (number, numbers) = super::number_choice();
            assert!((10..=99).contains(&number));
            assert_eq!(numbers.len(), 3);
            assert!(numbers.contains(&number));
            assert!(numbers.iter().all(|n| (10..=99).contains(n)));
            assert!(
                numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[0] != numbers[2]
            );
        }
    }
}
