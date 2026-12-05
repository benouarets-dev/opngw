//! Log export (PLAN §5.10, ADR-0040): a tenant's traffic records, security events and audit records
//! are sent to its own destinations – webhooks (HMAC-signed JSON), syslog (RFC 5424 over TLS,
//! RFC 5425 framing) or an OpenTelemetry collector (OTLP/HTTP, JSON encoding). A job sends what is
//! new every few seconds and remembers per destination and stream how far it got.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::api::AppState;
use crate::store::AuditFilter;

/// Where records go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    /// HTTPS POST of JSON batches, signed with HMAC-SHA-256.
    Webhook,
    /// RFC 5424 messages over TLS (`tls://host:port`; `tcp://` only to a loopback address).
    Syslog,
    /// OTLP/HTTP logs, JSON encoding (`https://collector:4318/v1/logs`).
    Otlp,
}

/// Which records are exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    /// Traffic log (ADR-0036).
    Traffic,
    /// Security events (firewall and managed rules).
    SecurityEvents,
    /// Audit log records of the tenant.
    Audit,
}

impl LogStream {
    /// Name in payloads and syslog message ids.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::SecurityEvents => "security_events",
            Self::Audit => "audit",
        }
    }
}

/// How far a destination got: the last exported id per stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursors {
    /// Last traffic log id.
    pub traffic: i64,
    /// Last security event id.
    pub security_events: i64,
    /// Last audit sequence number.
    pub audit: i64,
    /// Per gateway of a pinned tenant's region: last exported ids there (ADR-0042).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nodes: BTreeMap<String, NodeCursors>,
}

/// How far a destination got on one gateway of a data region.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCursors {
    /// Last traffic record id of that gateway.
    pub traffic: i64,
    /// Last security event id of that gateway.
    pub security_events: i64,
}

impl Cursors {
    const fn get(&self, stream: LogStream) -> i64 {
        match stream {
            LogStream::Traffic => self.traffic,
            LogStream::SecurityEvents => self.security_events,
            LogStream::Audit => self.audit,
        }
    }

    fn set(&mut self, stream: LogStream, value: i64) {
        match stream {
            LogStream::Traffic => self.traffic = value,
            LogStream::SecurityEvents => self.security_events = value,
            LogStream::Audit => self.audit = value,
        }
    }
}

/// A log export destination of a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct LogExport {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Label.
    pub name: String,
    /// Kind of destination.
    pub kind: ExportKind,
    /// URL (webhook, OTLP) or `tls://host:port` (syslog).
    pub endpoint: String,
    /// Exported streams.
    pub streams: Vec<LogStream>,
    /// Sending is switched on.
    pub enabled: bool,
    /// Sealed secret: the webhook signing key or the OTLP bearer token.
    #[serde(skip)]
    pub secret: Option<Vec<u8>>,
    /// Progress per stream.
    #[serde(skip)]
    pub cursors: Cursors,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last successful delivery.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
    /// Last failure (cleared by the next success).
    pub last_error: Option<String>,
}

/// Vault context of a destination's secret.
#[must_use]
pub fn secret_context(id: Uuid) -> String {
    format!("log-export:{id}")
}

/// Checks a destination's endpoint for its kind: https (http and plain TCP only to loopback).
///
/// # Errors
///
/// Returns a message if the endpoint is not acceptable.
pub fn check_endpoint(kind: ExportKind, endpoint: &str) -> Result<(), String> {
    match kind {
        ExportKind::Webhook | ExportKind::Otlp => crate::sso::oidc::check_url(endpoint).map(drop),
        ExportKind::Syslog => syslog_target(endpoint).map(drop),
    }
}

/// `(host, port, tls)` of a syslog endpoint.
fn syslog_target(endpoint: &str) -> Result<(String, u16, bool), String> {
    let (tls, rest) = if let Some(rest) = endpoint.strip_prefix("tls://") {
        (true, rest)
    } else if let Some(rest) = endpoint.strip_prefix("tcp://") {
        (false, rest)
    } else {
        return Err("syslog endpoints look like tls://host:6514".into());
    };
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or("syslog endpoints need a port, e.g. tls://host:6514")?;
    let port: u16 = port.parse().map_err(|_| format!("invalid port {port:?}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("syslog endpoints need a host".into());
    }
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if !tls && !loopback {
        return Err("plain TCP is only allowed to a loopback address; use tls://".into());
    }
    Ok((host.to_owned(), port, tls))
}

/// One record ready to send: its time, severity and JSON form.
#[derive(Debug, Clone)]
pub struct Record {
    /// Id or sequence number (the cursor after sending).
    pub id: i64,
    /// Time of the event.
    pub at: OffsetDateTime,
    /// Blocked requests and failed audit-worthy events are warnings, the rest information.
    pub warning: bool,
    /// The record as in the management API.
    pub value: Value,
}

/// Webhook payload and its signature header: `t=<unix>,v1=<hex HMAC-SHA-256 over "<t>.<body>">`.
#[must_use]
pub fn webhook_body(
    tenant: Uuid,
    stream: LogStream,
    records: &[Record],
    secret: &[u8],
    now: i64,
) -> (Vec<u8>, String) {
    let body = json!({
        "tenant_id": tenant,
        "stream": stream.as_str(),
        "records": records.iter().map(|r| &r.value).collect::<Vec<_>>(),
    })
    .to_string()
    .into_bytes();
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut signed = format!("{now}.").into_bytes();
    signed.extend_from_slice(&body);
    let tag = hmac::sign(&key, &signed);
    (
        body,
        format!("t={now},v1={}", opngw_core::audit::hex(tag.as_ref())),
    )
}

/// OTLP/HTTP JSON request (`ExportLogsServiceRequest`).
#[must_use]
pub fn otlp_body(tenant: Uuid, stream: LogStream, records: &[Record]) -> Vec<u8> {
    let attribute =
        |key: &str, value: &str| json!({ "key": key, "value": { "stringValue": value } });
    let logs: Vec<Value> = records
        .iter()
        .map(|r| {
            json!({
                "timeUnixNano": r.at.unix_timestamp_nanos().to_string(),
                "severityNumber": if r.warning { 13 } else { 9 },
                "severityText": if r.warning { "WARN" } else { "INFO" },
                "body": { "stringValue": r.value.to_string() },
                "attributes": [attribute("opngw.stream", stream.as_str())],
            })
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [
                attribute("service.name", "opngw"),
                attribute("opngw.tenant", &tenant.to_string()),
            ] },
            "scopeLogs": [{ "scope": { "name": "opngw" }, "logRecords": logs }],
        }]
    })
    .to_string()
    .into_bytes()
}

/// RFC 5424 messages with RFC 5425 octet-counting framing; facility local0, the record as JSON.
#[must_use]
pub fn syslog_frames(stream: LogStream, records: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        // local0 (16) * 8 + warning (4) or informational (6).
        let pri = if r.warning { 132 } else { 134 };
        let at = r.at.format(&Rfc3339).unwrap_or_else(|_| "-".into());
        let message = format!("<{pri}>1 {at} - opngw - {} - {}", stream.as_str(), r.value);
        out.extend_from_slice(format!("{} {message}", message.len()).as_bytes());
    }
    out
}

/// Sends batches to destinations.
#[derive(Clone)]
pub struct Sender {
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
    tls: tokio_rustls::TlsConnector,
}

impl std::fmt::Debug for Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sender").finish_non_exhaustive()
    }
}

/// Time a delivery may take.
const TIMEOUT: Duration = Duration::from_secs(10);

impl Default for Sender {
    fn default() -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // The ring provider supports the safe default protocol versions.
        #[allow(clippy::expect_used)]
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS 1.2 and 1.3 with ring")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Self {
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
            tls: tokio_rustls::TlsConnector::from(Arc::new(tls)),
        }
    }
}

impl Sender {
    /// Delivers one batch of a stream to a destination; `secret` is the opened secret.
    ///
    /// # Errors
    ///
    /// Returns why the destination did not accept the batch.
    pub async fn send(
        &self,
        export: &LogExport,
        stream: LogStream,
        records: &[Record],
        secret: Option<&[u8]>,
    ) -> Result<(), String> {
        match export.kind {
            ExportKind::Webhook => {
                let secret = secret.ok_or("the signing secret is missing")?;
                let now = crate::clock::now().unix_timestamp();
                let (body, signature) =
                    webhook_body(export.tenant_id, stream, records, secret, now);
                self.post(&export.endpoint, body, &[("x-opngw-signature", signature)])
                    .await
            }
            ExportKind::Otlp => {
                let body = otlp_body(export.tenant_id, stream, records);
                let auth = secret
                    .map(|s| format!("Bearer {}", String::from_utf8_lossy(s)))
                    .map(|v| ("authorization", v));
                self.post(&export.endpoint, body, auth.as_slice()).await
            }
            ExportKind::Syslog => {
                let frames = syslog_frames(stream, records);
                tokio::time::timeout(TIMEOUT, self.syslog(&export.endpoint, &frames))
                    .await
                    .map_err(|_| "no answer within 10 s".to_owned())?
            }
        }
    }

    /// POSTs a JSON body after the outbound URL check; non-2xx is an error.
    pub(crate) async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
        headers: &[(&str, String)],
    ) -> Result<(), String> {
        crate::sso::oidc::check_url(url)?;
        let mut request = Request::post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, format!("opngw/{}", opngw_core::VERSION));
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "no answer within 10 s".to_owned())?
            .map_err(|e| e.to_string())?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body = Limited::new(response.into_body(), 1024)
            .collect()
            .await
            .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
        let text = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
        Err(format!("HTTP {status}: {text}"))
    }

    async fn syslog(&self, endpoint: &str, frames: &[u8]) -> Result<(), String> {
        let (host, port, tls) = syslog_target(endpoint)?;
        let stream = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("{host}:{port}: {e}"))?;
        if tls {
            let name =
                rustls_pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
            let mut stream = self
                .tls
                .connect(name, stream)
                .await
                .map_err(|e| format!("{host}:{port}: {e}"))?;
            stream.write_all(frames).await.map_err(|e| e.to_string())?;
            stream.shutdown().await.map_err(|e| e.to_string())
        } else {
            let mut stream = stream;
            stream.write_all(frames).await.map_err(|e| e.to_string())?;
            stream.shutdown().await.map_err(|e| e.to_string())
        }
    }
}

/// A new signing secret for a webhook (shown once).
///
/// # Errors
///
/// Returns an error if the random number generator fails.
pub fn new_webhook_secret() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "random number generator failed".to_owned())?;
    Ok(format!("opngw_whsec_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Records per batch.
const BATCH: i64 = 500;
/// Batches per stream and run (bounds one run to 10 000 records per stream).
const BATCHES: usize = 20;
/// How often the job runs.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// Longest pause after failures.
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// The next records of a stream after `after`.
async fn records(
    state: &AppState,
    tenant: Uuid,
    stream: LogStream,
    after: i64,
) -> crate::store::StoreResult<Vec<Record>> {
    Ok(match stream {
        LogStream::Traffic => state
            .config
            .traffic_after(tenant, after, BATCH)
            .await?
            .into_iter()
            .map(|e| Record {
                id: e.id,
                at: e.at,
                warning: e.status >= 500,
                value: json_value(&e),
            })
            .collect(),
        LogStream::SecurityEvents => state
            .config
            .security_events_after(tenant, after, BATCH)
            .await?
            .into_iter()
            .map(|e| Record {
                id: e.id,
                at: e.at,
                warning: e.action == "block",
                value: json_value(&e),
            })
            .collect(),
        LogStream::Audit => state
            .store
            .audit_records(
                crate::store::AuditScope::Tenant(tenant),
                after,
                BATCH,
                &AuditFilter::default(),
            )
            .await?
            .into_iter()
            .map(|r| Record {
                id: r.seq,
                at: r.at,
                warning: false,
                value: json_value(&r),
            })
            .collect(),
    })
}

/// A record as JSON, as the management API returns it.
fn json_value(record: &impl Serialize) -> Value {
    serde_json::to_value(record).unwrap_or_default()
}

/// Sends what is new for one destination; returns the new cursors and the first error.
async fn deliver(
    state: &AppState,
    sender: &Sender,
    export: &LogExport,
) -> (Cursors, Option<String>) {
    let mut cursors = export.cursors.clone();
    let secret = match (&export.secret, &state.vault) {
        (Some(sealed), Some(vault)) => match vault.open(&secret_context(export.id), sealed) {
            Ok(secret) => Some(secret),
            Err(e) => return (cursors, Some(format!("cannot open the secret: {e}"))),
        },
        (Some(_), None) => return (cursors, Some("the vault is not configured".into())),
        (None, _) => None,
    };
    let region = match state.store.tenant(export.tenant_id).await {
        Ok(tenant) => tenant.and_then(|t| t.region),
        Err(e) => return (cursors, Some(e.to_string())),
    };
    for &stream in &export.streams {
        let result = match (&region, stream) {
            (Some(region), LogStream::Traffic | LogStream::SecurityEvents) => {
                deliver_regional(
                    state,
                    sender,
                    export,
                    stream,
                    region,
                    &mut cursors,
                    secret.as_deref(),
                )
                .await
            }
            _ => {
                deliver_central(
                    state,
                    sender,
                    export,
                    stream,
                    &mut cursors,
                    secret.as_deref(),
                )
                .await
            }
        };
        if let Err(error) = result {
            return (cursors, Some(error));
        }
    }
    (cursors, None)
}

/// New records of a stream from the control plane's store.
async fn deliver_central(
    state: &AppState,
    sender: &Sender,
    export: &LogExport,
    stream: LogStream,
    cursors: &mut Cursors,
    secret: Option<&[u8]>,
) -> Result<(), String> {
    for _ in 0..BATCHES {
        let batch = records(state, export.tenant_id, stream, cursors.get(stream))
            .await
            .map_err(|e| e.to_string())?;
        let Some(last) = batch.last().map(|r| r.id) else {
            break;
        };
        sender.send(export, stream, &batch, secret).await?;
        cursors.set(stream, last);
        if i64::try_from(batch.len()).unwrap_or(BATCH) < BATCH {
            break;
        }
    }
    Ok(())
}

/// New records of a pinned tenant from each connected gateway of its region, with a cursor per
/// gateway (ADR-0042). A gateway that does not answer is caught up in a later run; a new one starts
/// at the destination's creation (its ids are microseconds).
async fn deliver_regional(
    state: &AppState,
    sender: &Sender,
    export: &LogExport,
    stream: LogStream,
    region: &str,
    cursors: &mut Cursors,
    secret: Option<&[u8]>,
) -> Result<(), String> {
    let start = i64::try_from(export.created_at.unix_timestamp_nanos() / 1000).unwrap_or(0);
    for node in state.hub.regional().nodes_in(region) {
        let key = node.to_string();
        for _ in 0..BATCHES {
            let node_cursors = cursors.nodes.get(&key).copied();
            let after = node_cursors.map_or(start, |c| match stream {
                LogStream::SecurityEvents => c.security_events,
                _ => c.traffic,
            });
            let filter = opngw_core::regional::QueryFilter {
                after_id: Some(after.max(start)),
                oldest_first: true,
                limit: usize::try_from(BATCH).unwrap_or(500),
                ..opngw_core::regional::QueryFilter::default()
            };
            let body = serde_json::to_vec(&filter).unwrap_or_default();
            let Some(payload) = state
                .hub
                .regional()
                .ask_node(node, export.tenant_id, stream.as_str(), &body)
                .await
            else {
                break;
            };
            let batch = regional_records(export.tenant_id, stream, &payload)?;
            let Some(last) = batch.last().map(|r| r.id) else {
                break;
            };
            sender.send(export, stream, &batch, secret).await?;
            let entry = cursors.nodes.entry(key.clone()).or_insert(NodeCursors {
                traffic: start,
                security_events: start,
            });
            match stream {
                LogStream::SecurityEvents => entry.security_events = last,
                _ => entry.traffic = last,
            }
            if batch.len() < usize::try_from(BATCH).unwrap_or(500) {
                break;
            }
        }
    }
    Ok(())
}

/// A gateway's answer as records in the management API's form.
fn regional_records(
    tenant: Uuid,
    stream: LogStream,
    payload: &[u8],
) -> Result<Vec<Record>, String> {
    use crate::gateway::{SecurityEvent, TrafficEntry};
    use opngw_core::regional::{EventLine, TrafficLine};
    let invalid = |e: serde_json::Error| format!("invalid answer of a gateway: {e}");
    Ok(match stream {
        LogStream::SecurityEvents => serde_json::from_slice::<Vec<EventLine>>(payload)
            .map_err(invalid)?
            .into_iter()
            .map(|l| {
                let event = SecurityEvent::from_line(tenant, l);
                Record {
                    id: event.id,
                    at: event.at,
                    warning: event.action == "block",
                    value: json_value(&event),
                }
            })
            .collect(),
        _ => serde_json::from_slice::<Vec<TrafficLine>>(payload)
            .map_err(invalid)?
            .into_iter()
            .map(|l| {
                let entry = TrafficEntry::from_line(l);
                Record {
                    id: entry.id,
                    at: entry.at,
                    warning: entry.status >= 500,
                    value: json_value(&entry),
                }
            })
            .collect(),
    })
}

/// Runs every [`INTERVAL`] until `stop`: delivers new records to every enabled destination, with
/// exponential backoff per failing destination.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let sender = Sender::default();
    let mut paused = Backoff::default();
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        run_once(&state, &sender, &mut paused).await;
    }
}

/// Destinations that failed: when to try again and the last pause.
#[derive(Debug, Default)]
pub struct Backoff(HashMap<Uuid, (Instant, Duration)>);

/// One pass over all enabled destinations (also used by tests).
pub async fn run_once(state: &AppState, sender: &Sender, paused: &mut Backoff) {
    let paused = &mut paused.0;
    let exports = match state.config.enabled_log_exports().await {
        Ok(exports) => exports,
        Err(err) => {
            tracing::error!(error = %err, "log export: cannot load destinations");
            return;
        }
    };
    for export in exports {
        if paused
            .get(&export.id)
            .is_some_and(|(until, _)| Instant::now() < *until)
        {
            continue;
        }
        let (cursors, error) = deliver(state, sender, &export).await;
        if let Some(error) = &error {
            let pause = paused
                .get(&export.id)
                .map_or(INTERVAL, |(_, last)| (*last * 2).min(MAX_BACKOFF));
            paused.insert(export.id, (Instant::now() + pause, pause));
            tracing::warn!(export = %export.id, error, "log export failed");
        } else {
            paused.remove(&export.id);
        }
        if (cursors != export.cursors || error != export.last_error)
            && let Err(err) = state
                .config
                .record_log_export(export.id, &cursors, error.as_deref())
                .await
        {
            tracing::error!(error = %err, "log export: cannot store progress");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: i64) -> Record {
        Record {
            id,
            at: OffsetDateTime::from_unix_timestamp(1_795_478_400).unwrap(),
            warning: id == 2,
            value: json!({ "id": id }),
        }
    }

    #[test]
    fn endpoints_need_tls_unless_local() {
        assert!(check_endpoint(ExportKind::Webhook, "https://logs.example.com/in").is_ok());
        assert!(check_endpoint(ExportKind::Webhook, "http://logs.example.com/in").is_err());
        assert!(check_endpoint(ExportKind::Otlp, "http://127.0.0.1:4318/v1/logs").is_ok());
        assert!(check_endpoint(ExportKind::Syslog, "tls://logs.example.com:6514").is_ok());
        assert!(check_endpoint(ExportKind::Syslog, "tcp://logs.example.com:514").is_err());
        assert!(check_endpoint(ExportKind::Syslog, "tcp://127.0.0.1:514").is_ok());
        assert!(check_endpoint(ExportKind::Syslog, "tls://logs.example.com").is_err());
    }

    #[test]
    fn payload_formats() {
        let tenant = Uuid::nil();
        let (body, signature) = webhook_body(
            tenant,
            LogStream::Traffic,
            &[record(1)],
            b"secret",
            1_700_000_000,
        );
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"secret");
        let mut signed = b"1700000000.".to_vec();
        signed.extend_from_slice(&body);
        let expected = opngw_core::audit::hex(hmac::sign(&key, &signed).as_ref());
        assert_eq!(signature, format!("t=1700000000,v1={expected}"));
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["stream"], "traffic");
        assert_eq!(parsed["records"][0]["id"], 1);

        let frames =
            String::from_utf8(syslog_frames(LogStream::SecurityEvents, &[record(2)])).unwrap();
        let (length, message) = frames.split_once(' ').unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), message.len());
        assert_eq!(
            message,
            r#"<132>1 2026-11-24T00:00:00Z - opngw - security_events - {"id":2}"#
        );

        let otlp: Value =
            serde_json::from_slice(&otlp_body(tenant, LogStream::Audit, &[record(1)])).unwrap();
        let log = &otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(log["timeUnixNano"], "1795478400000000000");
        assert_eq!(log["severityText"], "INFO");
        assert_eq!(log["body"]["stringValue"], r#"{"id":1}"#);
    }
}
