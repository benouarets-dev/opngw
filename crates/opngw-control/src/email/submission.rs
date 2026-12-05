//! SMTP submission for applications (ADR-0108 §10): an ESMTP listener of the control plane
//! (RFC 6409; STARTTLS on one port, implicit TLS on another) that takes mail from applications
//! authenticated with a sending key created for SMTP. A message goes through the same core as the
//! HTTPS send API (verified domain, the key's `allowed_from`, suppression list, rate limit, bounded
//! queue, audit with `source: smtp`); `AUTH` is offered only over TLS.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::api::AppState;
use crate::store::EmailKey;

/// Longest command line, with CRLF.
const MAX_LINE: usize = 1000;
/// Time allowed per command and per `DATA` block.
const COMMAND_TIMEOUT: Duration = Duration::from_mins(5);
/// Failed `AUTH` attempts before the session ends.
const MAX_AUTH_FAILURES: usize = 3;
/// Rejected commands before the session ends.
const MAX_ERRORS: usize = 10;

fn default_hostname() -> String {
    "smtp.opngw".into()
}
const fn default_connections() -> usize {
    100
}

/// `[email.submission]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionConfig {
    /// The name in the greeting and in the certificate (default `smtp.opngw`, the private name of
    /// opngw's internal DNS).
    #[serde(default = "default_hostname")]
    pub hostname: String,
    /// Plain listener that requires STARTTLS before `AUTH`, e.g. `0.0.0.0:587`.
    pub starttls_listen: Option<SocketAddr>,
    /// Implicit TLS listener, e.g. `0.0.0.0:465`.
    pub tls_listen: Option<SocketAddr>,
    /// Certificate chain (PEM).
    pub cert: PathBuf,
    /// Private key (PEM).
    pub key: PathBuf,
    /// Sessions at the same time (default 100).
    #[serde(default = "default_connections")]
    pub max_connections: usize,
}

impl SubmissionConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.starttls_listen.is_none() && self.tls_listen.is_none() {
            return Err("email.submission needs starttls_listen, tls_listen or both");
        }
        if self.hostname.is_empty()
            || !self
                .hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err("email.submission.hostname is a host name");
        }
        if self.max_connections == 0 {
            return Err("email.submission.max_connections is positive");
        }
        Ok(())
    }

    /// The TLS acceptor of the listeners.
    ///
    /// # Errors
    ///
    /// Returns why the certificate or key cannot be used.
    pub fn acceptor(&self) -> Result<TlsAcceptor, String> {
        let certs = CertificateDer::pem_file_iter(&self.cert)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| format!("{}: {e}", self.cert.display()))?;
        let key = PrivateKeyDer::from_pem_file(&self.key)
            .map_err(|e| format!("{}: {e}", self.key.display()))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| e.to_string())?;
        Ok(TlsAcceptor::from(Arc::new(server)))
    }
}

/// An SMTP answer: code, enhanced status and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub enhanced: &'static str,
    pub text: String,
}

impl Reply {
    #[must_use]
    pub fn new(code: u16, enhanced: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            enhanced,
            text: text.into(),
        }
    }

    fn line(&self) -> String {
        let text = self.text.replace(['\r', '\n'], " ");
        format!("{} {} {}\r\n", self.code, self.enhanced, text)
    }
}

/// What a submission session hands to the send core.
#[derive(Debug, Clone)]
pub struct Submitted {
    pub key: EmailKey,
    /// Envelope sender, lowercase.
    pub mail_from: String,
    /// Envelope recipients, lowercase, without duplicates.
    pub recipients: Vec<String>,
    pub raw: Vec<u8>,
}

/// What the listener needs from the control plane: a way to look up credentials and to send.
#[async_trait::async_trait]
pub trait Backend: Send + Sync {
    /// The sending key for SMTP `username` and `password`, if they match.
    async fn authenticate(&self, username: &str, password: &str) -> Option<EmailKey>;
    /// Whether `from` may be used by `key` (answered at `MAIL FROM`).
    fn sender_allowed(&self, key: &EmailKey, from: &str) -> bool;
    /// Queues the message; the answer to `DATA`.
    async fn submit(&self, message: Submitted) -> Reply;
    /// Largest message and most recipients.
    fn limits(&self) -> (usize, usize);
}

/// The control plane as a [`Backend`].
#[allow(missing_debug_implementations)] // the whole state
pub struct ControlBackend(pub Arc<AppState>);

#[async_trait::async_trait]
impl Backend for ControlBackend {
    async fn authenticate(&self, username: &str, password: &str) -> Option<EmailKey> {
        let email = self.0.email.as_ref()?;
        let key = email
            .store
            .email_key_by_hash(&crate::auth::hash_token(password))
            .await
            .ok()
            .flatten()?;
        (key.smtp_username.as_deref() == Some(username)).then_some(key)
    }

    fn sender_allowed(&self, key: &EmailKey, from: &str) -> bool {
        let domain = from.rsplit_once('@').map_or("", |(_, d)| d);
        crate::api::email::permitted(&key.allowed_from, from, domain)
    }

    async fn submit(&self, message: Submitted) -> Reply {
        crate::api::email::submit_smtp(&self.0, message).await
    }

    fn limits(&self) -> (usize, usize) {
        self.0.email.as_ref().map_or((1024 * 1024, 50), |e| {
            (e.config.max_message_bytes, e.config.max_recipients)
        })
    }
}

/// Runs the configured listeners until `stop`.
///
/// # Errors
///
/// Returns why a listener could not start.
pub async fn serve(
    config: SubmissionConfig,
    backend: Arc<dyn Backend>,
    stop: watch::Receiver<bool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let acceptor = config.acceptor()?;
    let shared = Arc::new(Shared {
        hostname: config.hostname.clone(),
        acceptor,
        backend,
        slots: Semaphore::new(config.max_connections),
    });
    let mut jobs = Vec::new();
    for (address, implicit) in [(config.starttls_listen, false), (config.tls_listen, true)] {
        let Some(address) = address else { continue };
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| format!("email.submission {address}: {e}"))?;
        tracing::info!(%address, implicit_tls = implicit, "SMTP submission listening");
        jobs.push(tokio::spawn(accept(
            listener,
            implicit,
            Arc::clone(&shared),
            stop.clone(),
        )));
    }
    Ok(jobs)
}

/// What every session shares.
#[allow(missing_debug_implementations)] // TLS acceptor and backend
pub struct Shared {
    pub hostname: String,
    pub acceptor: TlsAcceptor,
    pub backend: Arc<dyn Backend>,
    pub slots: Semaphore,
}

/// Accepts sessions on one listener.
pub async fn accept(
    listener: TcpListener,
    implicit: bool,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let (stream, peer) = tokio::select! {
            _ = stop.changed() => return,
            accepted = listener.accept() => match accepted {
                Ok(found) => found,
                Err(error) => {
                    tracing::warn!(%error, "SMTP submission accept failed");
                    continue;
                }
            },
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(_slot) = shared.slots.try_acquire() else {
                let mut stream = stream;
                let _ = stream
                    .write_all(b"421 4.7.0 Too many connections, try again later\r\n")
                    .await;
                return;
            };
            if implicit {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(Duration::from_secs(30), shared.acceptor.accept(stream))
                        .await
                {
                    session(&shared, tls, true, true).await;
                } else {
                    tracing::debug!(%peer, "SMTP submission TLS handshake failed");
                }
            } else if let Some(plain) = session(&shared, stream, false, true).await {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(Duration::from_secs(30), shared.acceptor.accept(plain))
                        .await
                {
                    session(&shared, tls, true, false).await;
                } else {
                    tracing::debug!(%peer, "SMTP submission STARTTLS failed");
                }
            }
        });
    }
}

/// The state of a session.
#[derive(Default)]
struct State {
    hello: bool,
    key: Option<EmailKey>,
    mail_from: Option<String>,
    recipients: Vec<String>,
    errors: usize,
    auth_failures: usize,
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, text: &str) -> bool {
    stream.write_all(text.as_bytes()).await.is_ok() && stream.flush().await.is_ok()
}

/// One line (without CRLF); `None` at the end, a timeout or an overlong line.
async fn read_line<S: AsyncRead + Unpin>(reader: &mut BufReader<S>) -> Option<String> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        COMMAND_TIMEOUT,
        tokio::io::AsyncReadExt::take(&mut *reader, MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line),
    )
    .await
    .ok()?
    .ok()?;
    if read == 0 || line.len() > MAX_LINE || !line.ends_with(b"\n") {
        return None;
    }
    let text = String::from_utf8(line).ok()?;
    Some(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// The address of `<a@b>` with optional parameters after it.
fn path(argument: &str) -> Option<String> {
    let rest = argument.trim();
    let end = rest.find('>')?;
    let inner = rest.strip_prefix('<')?.get(..end - 1)?;
    let address = inner.trim().to_ascii_lowercase();
    (address.is_empty() || opngw_core::manifest::is_email_address(&address)).then_some(address)
}

/// A session on `stream`; returns the stream after `STARTTLS` (the caller continues with TLS).
/// `greet`: send the greeting (not after STARTTLS, where the client speaks first).
#[allow(clippy::too_many_lines)] // one arm per command
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    shared: &Shared,
    stream: S,
    tls: bool,
    greet: bool,
) -> Option<S> {
    let mut reader = BufReader::new(stream);
    let mut state = State::default();
    if greet
        && !send(
            reader.get_mut(),
            &format!("220 {} ESMTP opngw submission\r\n", shared.hostname),
        )
        .await
    {
        return None;
    }
    let (max_size, max_recipients) = shared.backend.limits();
    loop {
        let line = read_line(&mut reader).await?;
        let (verb, argument) = line
            .split_once(' ')
            .map_or((line.as_str(), ""), |(v, a)| (v, a));
        let verb = verb.to_ascii_uppercase();
        let answer: String = match verb.as_str() {
            "EHLO" | "HELO" => {
                state = State {
                    hello: true,
                    key: state.key.take(),
                    ..State::default()
                };
                if verb == "HELO" {
                    format!("250 {}\r\n", shared.hostname)
                } else {
                    let mut lines = vec![
                        shared.hostname.clone(),
                        "PIPELINING".into(),
                        format!("SIZE {max_size}"),
                        "8BITMIME".into(),
                        "ENHANCEDSTATUSCODES".into(),
                    ];
                    if tls {
                        lines.push("AUTH PLAIN LOGIN".into());
                    } else {
                        lines.push("STARTTLS".into());
                    }
                    let last = lines.len() - 1;
                    let mut out = String::new();
                    for (i, l) in lines.iter().enumerate() {
                        out.push_str("250");
                        out.push(if i == last { ' ' } else { '-' });
                        out.push_str(l);
                        out.push_str("\r\n");
                    }
                    out
                }
            }
            "STARTTLS" if !tls => {
                if !reader.buffer().is_empty() {
                    // Commands pipelined after STARTTLS would be injected into the TLS session.
                    let _ = send(
                        reader.get_mut(),
                        "501 5.5.1 Nothing may follow STARTTLS\r\n",
                    )
                    .await;
                    return None;
                }
                if !send(reader.get_mut(), "220 2.0.0 Ready to start TLS\r\n").await {
                    return None;
                }
                return Some(reader.into_inner());
            }
            "AUTH" if !tls => "530 5.7.0 Must issue a STARTTLS command first\r\n".into(),
            "AUTH" if state.key.is_some() => "503 5.5.1 Already authenticated\r\n".into(),
            "AUTH" if !state.hello => "503 5.5.1 Say EHLO first\r\n".into(),
            "AUTH" => {
                let (username, password) = auth(&mut reader, argument).await?;
                if let Some(key) = shared.backend.authenticate(&username, &password).await {
                    state.key = Some(key);
                    "235 2.7.0 Authentication successful\r\n".into()
                } else {
                    state.auth_failures += 1;
                    if state.auth_failures >= MAX_AUTH_FAILURES {
                        let _ =
                            send(reader.get_mut(), "421 4.7.0 Too many failed attempts\r\n").await;
                        return None;
                    }
                    "535 5.7.8 Authentication credentials invalid\r\n".into()
                }
            }
            "MAIL" => match (
                &state.key,
                argument.to_ascii_uppercase().starts_with("FROM:"),
            ) {
                (None, _) => "530 5.7.0 Authentication required\r\n".into(),
                (Some(_), false) => "501 5.5.4 Syntax: MAIL FROM:<address>\r\n".into(),
                (Some(key), true) => match path(&argument[5..]) {
                    Some(from) if !from.is_empty() && shared.backend.sender_allowed(key, &from) => {
                        state.mail_from = Some(from);
                        state.recipients.clear();
                        "250 2.1.0 OK\r\n".into()
                    }
                    Some(from) if !from.is_empty() => {
                        format!("550 5.7.1 This credential may not send from {from}\r\n")
                    }
                    _ => "501 5.1.7 Bad sender address\r\n".into(),
                },
            },
            "RCPT" => match (
                &state.mail_from,
                argument.to_ascii_uppercase().starts_with("TO:"),
            ) {
                (None, _) => "503 5.5.1 Need MAIL first\r\n".into(),
                (Some(_), false) => "501 5.5.4 Syntax: RCPT TO:<address>\r\n".into(),
                (Some(_), true) => match path(&argument[3..]) {
                    Some(to) if !to.is_empty() => {
                        if state.recipients.contains(&to) {
                            "250 2.1.5 OK\r\n".into()
                        } else if state.recipients.len() >= max_recipients {
                            "452 4.5.3 Too many recipients\r\n".into()
                        } else {
                            state.recipients.push(to);
                            "250 2.1.5 OK\r\n".into()
                        }
                    }
                    _ => "501 5.1.3 Bad recipient address\r\n".into(),
                },
            },
            "DATA" => {
                if state.recipients.is_empty() {
                    "503 5.5.1 Need RCPT first\r\n".into()
                } else {
                    if !send(reader.get_mut(), "354 End data with <CR><LF>.<CR><LF>\r\n").await {
                        return None;
                    }
                    let body = data(&mut reader, max_size).await?;
                    let reply = match body {
                        None => Reply::new(
                            552,
                            "5.3.4",
                            format!("Message larger than {max_size} bytes"),
                        ),
                        Some(raw) => {
                            shared
                                .backend
                                .submit(Submitted {
                                    key: state.key.clone()?,
                                    mail_from: state.mail_from.clone()?,
                                    recipients: state.recipients.clone(),
                                    raw,
                                })
                                .await
                        }
                    };
                    state.mail_from = None;
                    state.recipients.clear();
                    reply.line()
                }
            }
            "RSET" => {
                state.mail_from = None;
                state.recipients.clear();
                "250 2.0.0 OK\r\n".into()
            }
            "NOOP" => "250 2.0.0 OK\r\n".into(),
            "QUIT" => {
                let _ = send(reader.get_mut(), "221 2.0.0 Bye\r\n").await;
                return None;
            }
            "VRFY" | "EXPN" => "502 5.5.1 Not available\r\n".into(),
            _ => {
                state.errors += 1;
                "500 5.5.2 Command not recognized\r\n".into()
            }
        };
        if answer.starts_with('5') {
            state.errors += 1;
        }
        if !send(reader.get_mut(), &answer).await || state.errors > MAX_ERRORS {
            return None;
        }
    }
}

/// Reads `AUTH PLAIN` or `AUTH LOGIN`; `(username, password)`, or `None` to end the session.
async fn auth<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    argument: &str,
) -> Option<(String, String)> {
    let (mechanism, initial) = argument
        .split_once(' ')
        .map_or((argument, None), |(m, i)| (m, Some(i.trim().to_owned())));
    let decode = |text: &str| {
        STANDARD
            .decode(text.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
    };
    match mechanism.to_ascii_uppercase().as_str() {
        "PLAIN" => {
            let response = if let Some(i) = initial {
                i
            } else {
                send(reader.get_mut(), "334 \r\n").await.then_some(())?;
                read_line(reader).await?
            };
            let text = decode(&response).unwrap_or_default();
            let mut parts = text.split('\0');
            let _authzid = parts.next();
            let user = parts.next().unwrap_or_default().to_owned();
            let pass = parts.next().unwrap_or_default().to_owned();
            Some((user, pass))
        }
        "LOGIN" => {
            let user = if let Some(i) = initial {
                decode(&i).unwrap_or_default()
            } else {
                send(reader.get_mut(), "334 VXNlcm5hbWU6\r\n")
                    .await
                    .then_some(())?;
                decode(&read_line(reader).await?).unwrap_or_default()
            };
            send(reader.get_mut(), "334 UGFzc3dvcmQ6\r\n")
                .await
                .then_some(())?;
            let pass = decode(&read_line(reader).await?).unwrap_or_default();
            Some((user, pass))
        }
        _ => Some((String::new(), String::new())),
    }
}

/// The message after `DATA` up to the lone dot, dot-unstuffed; `Some(None)` when larger than
/// `max` (read to its end), `None` when the session broke.
async fn data<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    max: usize,
) -> Option<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut too_large = false;
    loop {
        let mut line = Vec::new();
        let read = tokio::time::timeout(COMMAND_TIMEOUT, reader.read_until(b'\n', &mut line))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        if line == b".\r\n" || line == b".\n" {
            break;
        }
        let line = line.strip_prefix(b".").unwrap_or(&line);
        if out.len() + line.len() > max {
            too_large = true;
            out.clear();
        }
        if !too_large {
            out.extend_from_slice(line);
        }
    }
    Some((!too_large).then_some(out))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Fake {
        sent: Mutex<Vec<Submitted>>,
    }

    fn key() -> EmailKey {
        EmailKey {
            id: uuid::Uuid::now_v7(),
            tenant_id: uuid::Uuid::now_v7(),
            name: "app".into(),
            token_hash: Vec::new(),
            allowed_from: vec!["example.com".into()],
            application_id: Some(uuid::Uuid::now_v7()),
            created_at: crate::clock::now(),
            last_used_at: None,
            smtp_username: Some("opngw-smtp-0123456789".into()),
        }
    }

    #[async_trait::async_trait]
    impl Backend for Fake {
        async fn authenticate(&self, username: &str, password: &str) -> Option<EmailKey> {
            (username == "opngw-smtp-0123456789" && password == "opngw_mail_secret").then(key)
        }
        fn sender_allowed(&self, key: &EmailKey, from: &str) -> bool {
            crate::api::email::permitted(&key.allowed_from, from, from.rsplit_once('@').unwrap().1)
        }
        async fn submit(&self, message: Submitted) -> Reply {
            self.sent.lock().unwrap().push(message);
            Reply::new(250, "2.0.0", "queued as 1")
        }
        fn limits(&self) -> (usize, usize) {
            (1000, 2)
        }
    }

    async fn talk(lines: &[&str], tls: bool) -> (String, Vec<Submitted>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let fake = Arc::new(Fake {
            sent: Mutex::new(Vec::new()),
        });
        let backend: Arc<dyn Backend> = fake.clone();
        // A self-signed acceptor is not needed: sessions run on the duplex stream directly.
        let shared = Shared {
            hostname: "smtp.opngw".into(),
            acceptor: TlsAcceptor::from(Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())),
            )),
            backend,
            slots: Semaphore::new(1),
        };
        let (mut read, mut write) = tokio::io::split(client);
        let script: Vec<String> = lines.iter().map(|l| format!("{l}\r\n")).collect();
        let writer = tokio::spawn(async move {
            for line in script {
                if write.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            write
        });
        let server =
            tokio::spawn(async move { session(&shared, server, tls, true).await.is_some() });
        let _write = writer.await.unwrap();
        let _ = server.await;
        let mut out = String::new();
        let mut buf = vec![0u8; 64 * 1024];
        let n = tokio::io::AsyncReadExt::read(&mut read, &mut buf)
            .await
            .unwrap_or(0);
        out.push_str(&String::from_utf8_lossy(&buf[..n]));
        let sent = std::mem::take(&mut *fake.sent.lock().unwrap());
        (out, sent)
    }

    #[tokio::test]
    async fn authenticated_submission_over_tls() {
        let plain = STANDARD.encode("\0opngw-smtp-0123456789\0opngw_mail_secret");
        let auth = format!("AUTH PLAIN {plain}");
        let (out, sent) = talk(
            &[
                "EHLO app",
                "MAIL FROM:<noreply@example.com>",
                &auth,
                "MAIL FROM:<noreply@other.example>",
                "MAIL FROM:<NoReply@example.com> SIZE=100",
                "RCPT TO:<a@example.org>",
                "RCPT TO:<b@example.org>",
                "RCPT TO:<c@example.org>",
                "DATA",
                "From: noreply@example.com",
                "",
                "..dot",
                ".",
                "QUIT",
            ],
            true,
        )
        .await;
        assert!(
            out.contains("250-AUTH PLAIN LOGIN") || out.contains("250 AUTH PLAIN LOGIN"),
            "{out}"
        );
        assert!(out.contains("530 5.7.0 Authentication required"), "{out}");
        assert!(out.contains("235 2.7.0"), "{out}");
        assert!(out.contains("550 5.7.1"), "{out}");
        assert!(out.contains("452 4.5.3"), "{out}");
        assert!(out.contains("250 2.0.0 queued as 1"), "{out}");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].mail_from, "noreply@example.com");
        assert_eq!(sent[0].recipients, ["a@example.org", "b@example.org"]);
        assert_eq!(sent[0].raw, b"From: noreply@example.com\r\n\r\n.dot\r\n");
    }

    #[tokio::test]
    async fn no_auth_without_tls_and_failures_end_the_session() {
        let (out, _) = talk(&["EHLO app", "AUTH PLAIN AAAA", "QUIT"], false).await;
        assert!(
            out.contains("STARTTLS") && !out.contains("AUTH PLAIN LOGIN"),
            "{out}"
        );
        assert!(out.contains("530 5.7.0 Must issue a STARTTLS"), "{out}");
        let bad = format!("AUTH PLAIN {}", STANDARD.encode("\0u\0wrong"));
        let (out, _) = talk(&["EHLO app", &bad, &bad, &bad, "NOOP"], true).await;
        assert_eq!(out.matches("535 5.7.8").count(), 2, "{out}");
        assert!(out.contains("421 4.7.0"), "{out}");
        assert!(!out.contains("250 2.0.0 OK"), "{out}");
    }

    #[test]
    fn paths() {
        assert_eq!(path("<A@Example.com>").as_deref(), Some("a@example.com"));
        assert_eq!(
            path("<a@example.com> SIZE=10").as_deref(),
            Some("a@example.com")
        );
        assert_eq!(path("<>").as_deref(), Some(""));
        assert_eq!(path("a@example.com"), None);
        assert_eq!(path("<not an address>"), None);
    }
}
