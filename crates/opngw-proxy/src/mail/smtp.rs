//! The ESMTP listener (RFC 5321 with STARTTLS, SIZE, 8BITMIME, PIPELINING and enhanced status
//! codes). No `AUTH` and no relaying: a recipient is accepted only when the control plane says
//! so, and a message is answered only after the control plane handled it.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use opngw_core::config::SmtpConfig;
use opngw_proto::mail::{InboundMessage, RecipientRequest, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use super::auth::Checker;
use super::{Inbound, verdict};
use crate::connlimit::{PerClient, client_key};

/// Longest command line, with CRLF (RFC 5321 §4.5.3.1.4 says 512; 1000 is the text line limit and
/// leaves room for `MAIL FROM` parameters).
const MAX_LINE: usize = 1000;
/// Time allowed per command and per `DATA` block.
const COMMAND_TIMEOUT: Duration = Duration::from_mins(5);
/// Time allowed for the TLS handshake.
const TLS_TIMEOUT: Duration = Duration::from_secs(30);
/// Rejected commands before the session ends.
const MAX_ERRORS: usize = 10;
/// More `Received` headers mean a loop (RFC 5321 §6.3).
const MAX_HOPS: usize = 30;
/// How long a recipient answer is reused.
const ACCEPTED_TTL: Duration = Duration::from_secs(60);
const REJECTED_TTL: Duration = Duration::from_secs(10);
/// Remembered recipient answers and rate buckets before they are emptied.
const MAX_ENTRIES: usize = 10_000;

/// A bound, not yet running SMTP listener.
pub struct SmtpServer {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for SmtpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpServer")
            .field("address", &self.listener.local_addr().ok())
            .finish_non_exhaustive()
    }
}

/// What every session shares.
struct Shared {
    config: SmtpConfig,
    tls: TlsAcceptor,
    inbound: Arc<dyn Inbound>,
    checker: Arc<Checker>,
    recipients: Mutex<HashMap<String, (Verdict, Instant)>>,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl Shared {
    /// Takes one message from the client's rate (`messages_per_minute_per_ip`).
    fn take(&self, ip: IpAddr) -> bool {
        let rate = f64::from(self.config.messages_per_minute_per_ip);
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() > MAX_ENTRIES {
            buckets.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_mins(1));
        }
        let (tokens, at) = buckets.entry(client_key(ip)).or_insert((rate, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * rate / 60.0).min(rate);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// The control plane's answer for a recipient, reused for a short while.
    async fn recipient(&self, request: RecipientRequest) -> Verdict {
        let key = request.recipient.to_ascii_lowercase();
        let now = Instant::now();
        if let Some((answer, until)) = self
            .recipients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            && *until > now
        {
            return answer.clone();
        }
        let answer = match self.inbound.recipient(request).await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(%error, "the control plane cannot be asked about a recipient");
                return verdict(451, "4.4.3", "Temporary failure, try again later");
            }
        };
        if answer.code < 400 || answer.code >= 500 {
            let ttl = if answer.code < 400 {
                ACCEPTED_TTL
            } else {
                REJECTED_TTL
            };
            let mut cache = self
                .recipients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if cache.len() > MAX_ENTRIES {
                cache.clear();
            }
            cache.insert(key, (answer.clone(), now + ttl));
        }
        answer
    }
}

impl SmtpServer {
    /// Binds `config.address`. `tls` is the edge's listener configuration (its certificates);
    /// its ALPN protocols are not offered for mail.
    ///
    /// # Errors
    ///
    /// Returns why the address cannot be bound.
    pub async fn bind(
        config: &SmtpConfig,
        tls: &rustls::ServerConfig,
        inbound: Arc<dyn Inbound>,
        checker: Arc<Checker>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(&config.address).await?;
        let mut tls = tls.clone();
        tls.alpn_protocols.clear();
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                config: config.clone(),
                tls: TlsAcceptor::from(Arc::new(tls)),
                inbound,
                checker,
                recipients: Mutex::default(),
                buckets: Mutex::default(),
            }),
        })
    }

    /// The bound address.
    ///
    /// # Errors
    ///
    /// Returns the socket's error.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts sessions until `stop` changes; open sessions finish on their own.
    pub async fn serve(self, mut stop: watch::Receiver<bool>) {
        let connections = Arc::new(Semaphore::new(self.shared.config.max_connections));
        let per_client = PerClient::new(self.shared.config.max_connections_per_ip);
        if let Ok(address) = self.listener.local_addr() {
            tracing::info!(%address, "smtp listening");
        }
        loop {
            let (mut stream, peer) = tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "smtp accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = stop.changed() => return,
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                let _ = stream
                    .write_all(b"421 4.3.2 Too many connections, try again later\r\n")
                    .await;
                continue;
            };
            let Some(slot) = per_client.acquire(peer.ip()) else {
                let _ = stream
                    .write_all(b"421 4.7.0 Too many connections from your address\r\n")
                    .await;
                continue;
            };
            let shared = Arc::clone(&self.shared);
            tokio::spawn(async move {
                let _held = (permit, slot);
                session(shared, stream, peer).await;
            });
        }
    }
}

/// The state of one session.
#[derive(Debug, Default)]
struct State {
    peer: Option<SocketAddr>,
    helo: Option<String>,
    tls: bool,
    mail_from: Option<String>,
    recipients: Vec<String>,
    errors: usize,
}

impl State {
    fn reset(&mut self) {
        self.mail_from = None;
        self.recipients.clear();
    }
}

/// How a protocol run ended.
enum Flow<S> {
    /// Closed (QUIT, an error, a timeout).
    Done,
    /// `STARTTLS` was accepted: the plain stream, without what was buffered after the command.
    StartTls(S),
}

async fn session(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr) {
    let mut state = State {
        peer: Some(peer),
        ..State::default()
    };
    let mut reader = BufReader::new(stream);
    // DNS blocklists (ADR-0157 §3): a listed public client is refused at the greeting.
    if !shared.config.dnsbl.is_empty()
        && super::auth::public(peer.ip())
        && let Some(zone) = shared.checker.dnsbl(peer.ip(), &shared.config.dnsbl).await
    {
        tracing::info!(client = %peer.ip(), zone, "SMTP client refused: listed by a DNS blocklist");
        let _ = reply(
            &mut reader,
            &format!(
                "554 5.7.1 Client host [{}] blocked using {zone}\r\n",
                peer.ip()
            ),
        )
        .await;
        return;
    }
    if reply(
        &mut reader,
        &format!("220 {} ESMTP opngw\r\n", shared.config.hostname),
    )
    .await
    .is_err()
    {
        return;
    }
    let Flow::StartTls(stream) = run(&shared, reader, &mut state).await else {
        return;
    };
    let Ok(Ok(tls)) = tokio::time::timeout(TLS_TIMEOUT, shared.tls.accept(stream)).await else {
        return;
    };
    // RFC 3207 §4.2: everything known before STARTTLS is forgotten.
    state = State {
        peer: Some(peer),
        tls: true,
        errors: state.errors,
        ..State::default()
    };
    let _ = run(&shared, BufReader::new(tls), &mut state).await;
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    text: &str,
) -> std::io::Result<()> {
    let inner = stream.get_mut();
    inner.write_all(text.as_bytes()).await?;
    inner.flush().await
}

fn answer(v: &Verdict) -> String {
    let message = v.message.replace(['\r', '\n'], " ");
    if v.enhanced.is_empty() {
        format!("{} {message}\r\n", v.code)
    } else {
        format!("{} {} {message}\r\n", v.code, v.enhanced)
    }
}

/// A line without its line end, `Ok(None)` at the end of the stream, `Err` for a line that is too
/// long (the rest of it is read and dropped).
async fn read_line<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    max: usize,
) -> std::io::Result<Option<Result<Vec<u8>, ()>>> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(None);
        }
        let (take, done) = match buffer.iter().position(|&b| b == b'\n') {
            Some(at) => (at + 1, true),
            None => (buffer.len(), false),
        };
        if !too_long {
            if line.len() + take > max {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(&buffer[..take]);
            }
        }
        reader.consume(take);
        if done {
            if too_long {
                return Ok(Some(Err(())));
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            return Ok(Some(Ok(line)));
        }
    }
}

/// The address in `<…>` after a command's colon and the parameters after it.
fn path(argument: &str) -> Option<(String, Vec<String>)> {
    let argument = argument.trim_start();
    let rest = argument.strip_prefix('<')?;
    let end = rest.find('>')?;
    let mut address = rest[..end].trim().to_owned();
    // A source route (`@a,@b:user@c`) is ignored (RFC 5321 §4.1.1.3).
    if address.starts_with('@')
        && let Some((_, mailbox)) = address.split_once(':')
    {
        address = mailbox.to_owned();
    }
    if address.len() > 254 || address.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let parameters = rest[end + 1..]
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    Some((address, parameters))
}

fn valid_mailbox(address: &str) -> bool {
    match address.rsplit_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && local.len() <= 64
                && !domain.is_empty()
                && domain.contains('.')
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        }
        None => false,
    }
}

/// Runs the protocol on `reader` until it ends or `STARTTLS` hands the stream back.
#[allow(clippy::too_many_lines)]
async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    shared: &Shared,
    mut reader: BufReader<S>,
    state: &mut State,
) -> Flow<S> {
    let config = &shared.config;
    loop {
        if state.errors >= MAX_ERRORS {
            let _ = reply(
                &mut reader,
                "421 4.7.0 Too many errors, closing connection\r\n",
            )
            .await;
            return Flow::Done;
        }
        let line =
            match tokio::time::timeout(COMMAND_TIMEOUT, read_line(&mut reader, MAX_LINE)).await {
                Ok(Ok(Some(line))) => line,
                Ok(Ok(None) | Err(_)) => return Flow::Done,
                Err(_) => {
                    let _ = reply(&mut reader, "421 4.4.2 Timeout, closing connection\r\n").await;
                    return Flow::Done;
                }
            };
        let Ok(line) = line else {
            state.errors += 1;
            if reply(&mut reader, "500 5.5.2 Line too long\r\n")
                .await
                .is_err()
            {
                return Flow::Done;
            }
            continue;
        };
        let text = String::from_utf8_lossy(&line).into_owned();
        let (verb, argument) = match text.split_once(' ') {
            Some((verb, argument)) => (verb.to_ascii_uppercase(), argument.trim().to_owned()),
            None => (text.trim().to_ascii_uppercase(), String::new()),
        };
        let response = match verb.as_str() {
            "EHLO" | "HELO" => {
                if argument.is_empty() || argument.contains(char::is_whitespace) {
                    state.errors += 1;
                    "501 5.5.4 Syntax: EHLO hostname\r\n".to_owned()
                } else {
                    state.helo = Some(argument.clone());
                    state.reset();
                    if verb == "HELO" {
                        format!("250 {}\r\n", config.hostname)
                    } else {
                        let mut lines = vec![
                            config.hostname.clone(),
                            "PIPELINING".to_owned(),
                            format!("SIZE {}", config.max_message_bytes),
                            "8BITMIME".to_owned(),
                            "ENHANCEDSTATUSCODES".to_owned(),
                        ];
                        if !state.tls {
                            lines.push("STARTTLS".to_owned());
                        }
                        let last = lines.len() - 1;
                        lines
                            .iter()
                            .enumerate()
                            .fold(String::new(), |mut out, (i, l)| {
                                let _ =
                                    write!(out, "250{}{l}\r\n", if i == last { ' ' } else { '-' });
                                out
                            })
                    }
                }
            }
            "STARTTLS" => {
                if state.tls {
                    state.errors += 1;
                    "503 5.5.1 TLS already active\r\n".to_owned()
                } else if !argument.is_empty() {
                    state.errors += 1;
                    "501 5.5.4 STARTTLS takes no parameters\r\n".to_owned()
                } else {
                    if reply(&mut reader, "220 2.0.0 Ready to start TLS\r\n")
                        .await
                        .is_err()
                    {
                        return Flow::Done;
                    }
                    // Dropping the buffer discards commands pipelined after STARTTLS.
                    return Flow::StartTls(reader.into_inner());
                }
            }
            "MAIL" => mail(shared, state, &argument),
            "RCPT" => rcpt(shared, state, &argument).await,
            "DATA" => {
                if state.mail_from.is_none() || state.recipients.is_empty() {
                    state.errors += 1;
                    "503 5.5.1 Need MAIL and RCPT first\r\n".to_owned()
                } else {
                    if reply(&mut reader, "354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .is_err()
                    {
                        return Flow::Done;
                    }
                    match data(shared, state, &mut reader).await {
                        Some(response) => response,
                        None => return Flow::Done,
                    }
                }
            }
            "BDAT" => {
                state.errors += 1;
                "502 5.5.1 CHUNKING is not supported\r\n".to_owned()
            }
            "RSET" => {
                state.reset();
                "250 2.0.0 OK\r\n".to_owned()
            }
            "NOOP" => "250 2.0.0 OK\r\n".to_owned(),
            "VRFY" => {
                "252 2.1.5 Cannot verify the user, but will accept mail for it\r\n".to_owned()
            }
            "EXPN" | "AUTH" | "ETRN" | "TURN" => {
                state.errors += 1;
                "502 5.5.1 Command not implemented\r\n".to_owned()
            }
            "HELP" => "214 2.0.0 See RFC 5321\r\n".to_owned(),
            "QUIT" => {
                let _ = reply(&mut reader, "221 2.0.0 Bye\r\n").await;
                return Flow::Done;
            }
            _ => {
                state.errors += 1;
                "500 5.5.2 Command not recognized\r\n".to_owned()
            }
        };
        let close = response.starts_with("421");
        if reply(&mut reader, &response).await.is_err() || close {
            return Flow::Done;
        }
    }
}

fn mail(shared: &Shared, state: &mut State, argument: &str) -> String {
    let config = &shared.config;
    if state.helo.is_none() {
        state.errors += 1;
        return "503 5.5.1 Send EHLO first\r\n".to_owned();
    }
    if state.mail_from.is_some() {
        state.errors += 1;
        return "503 5.5.1 Nested MAIL command\r\n".to_owned();
    }
    if config.require_tls && !state.tls {
        state.errors += 1;
        return "530 5.7.0 Must issue a STARTTLS command first\r\n".to_owned();
    }
    let Some(rest) = argument
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("FROM:"))
        .map(|_| &argument[5..])
    else {
        state.errors += 1;
        return "501 5.5.4 Syntax: MAIL FROM:<address>\r\n".to_owned();
    };
    let Some((address, parameters)) = path(rest) else {
        state.errors += 1;
        return "501 5.1.7 Bad sender address syntax\r\n".to_owned();
    };
    if !address.is_empty() && !valid_mailbox(&address) {
        state.errors += 1;
        return "501 5.1.7 Bad sender address syntax\r\n".to_owned();
    }
    for parameter in &parameters {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        match name.to_ascii_uppercase().as_str() {
            "SIZE" => match value.parse::<usize>() {
                Ok(size) if size > config.max_message_bytes => {
                    return "552 5.3.4 Message size exceeds the fixed limit\r\n".to_owned();
                }
                Ok(_) => {}
                Err(_) => {
                    state.errors += 1;
                    return "501 5.5.4 Bad SIZE parameter\r\n".to_owned();
                }
            },
            "BODY"
                if value.eq_ignore_ascii_case("8BITMIME") || value.eq_ignore_ascii_case("7BIT") => {
            }
            _ => {
                state.errors += 1;
                return "555 5.5.4 Unsupported MAIL parameter\r\n".to_owned();
            }
        }
    }
    let ip = state
        .peer
        .map_or(IpAddr::from([0, 0, 0, 0]), |peer| peer.ip());
    if !shared.take(ip) {
        return "421 4.7.0 Too many messages from your address, try again later\r\n".to_owned();
    }
    state.mail_from = Some(address);
    "250 2.1.0 OK\r\n".to_owned()
}

async fn rcpt(shared: &Shared, state: &mut State, argument: &str) -> String {
    let Some(mail_from) = state.mail_from.clone() else {
        state.errors += 1;
        return "503 5.5.1 Need MAIL first\r\n".to_owned();
    };
    let Some(rest) = argument
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("TO:"))
        .map(|_| &argument[3..])
    else {
        state.errors += 1;
        return "501 5.5.4 Syntax: RCPT TO:<address>\r\n".to_owned();
    };
    let Some((address, parameters)) = path(rest) else {
        state.errors += 1;
        return "501 5.1.3 Bad recipient address syntax\r\n".to_owned();
    };
    if !valid_mailbox(&address) {
        state.errors += 1;
        return "501 5.1.3 Bad recipient address syntax\r\n".to_owned();
    }
    if !parameters.is_empty() {
        state.errors += 1;
        return "555 5.5.4 Unsupported RCPT parameter\r\n".to_owned();
    }
    if state.recipients.len() >= shared.config.max_recipients {
        return "452 4.5.3 Too many recipients\r\n".to_owned();
    }
    let lower = address.to_ascii_lowercase();
    if state.recipients.contains(&lower) {
        return "250 2.1.5 OK\r\n".to_owned();
    }
    let answer = shared
        .recipient(RecipientRequest {
            mail_from,
            recipient: lower.clone(),
            client_ip: state.peer.map_or_default(|p| p.ip().to_string()),
        })
        .await;
    if answer.code == 250 {
        state.recipients.push(lower);
    } else if answer.code >= 500 {
        state.errors += 1;
    }
    self::answer(&answer)
}

/// Reads the message after `354`; `None` when the session is over.
async fn data<S: AsyncRead + AsyncWrite + Unpin>(
    shared: &Shared,
    state: &mut State,
    reader: &mut BufReader<S>,
) -> Option<String> {
    let max = shared.config.max_message_bytes;
    let mut body = Vec::with_capacity(64 * 1024);
    let mut too_large = false;
    loop {
        // Text lines are at most 1000 octets (RFC 5321 §4.5.3.1.6); longer ones are taken as
        // they are, up to the size limit.
        let line = match tokio::time::timeout(COMMAND_TIMEOUT, read_line(reader, max.max(MAX_LINE)))
            .await
        {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None) | Err(_)) => return None,
            Err(_) => {
                let _ = reply(reader, "421 4.4.2 Timeout, closing connection\r\n").await;
                return None;
            }
        };
        let Ok(line) = line else {
            too_large = true;
            continue;
        };
        if line == b"." {
            break;
        }
        let line = line.strip_prefix(b".").unwrap_or(&line);
        if body.len() + line.len() + 2 > max {
            too_large = true;
        }
        if !too_large {
            body.extend_from_slice(line);
            body.extend_from_slice(b"\r\n");
        }
    }
    let response = if too_large {
        "552 5.3.4 Message size exceeds the fixed limit\r\n".to_owned()
    } else {
        deliver(shared, state, body).await
    };
    state.reset();
    Some(response)
}

/// A queue id: 16 hex digits of the time and a random part.
fn queue_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    format!(
        "{:012X}{:08X}",
        nanos & 0xFFFF_FFFF_FFFF,
        u32::from_be_bytes(random)
    )
}

/// The header section of `raw` (up to the empty line) and the rest.
fn split_headers(raw: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    while at < raw.len() {
        let end = raw[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |p| at + p + 1);
        let line = &raw[at..end];
        if line == b"\r\n" || line == b"\n" {
            return (&raw[..at], &raw[at..]);
        }
        at = end;
    }
    (raw, &[])
}

/// Header fields of a header section, each with its continuation lines.
fn fields(headers: &[u8]) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at < headers.len() {
        let end = headers[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(headers.len(), |p| at + p + 1);
        let continuation = at > start && matches!(headers[at], b' ' | b'\t');
        if !continuation && at > start {
            out.push(&headers[start..at]);
            start = at;
        }
        at = end;
    }
    if start < headers.len() {
        out.push(&headers[start..]);
    }
    out
}

fn field_name(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == b':').unwrap_or(0);
    String::from_utf8_lossy(&field[..end])
        .trim()
        .to_ascii_lowercase()
}

/// The message with the edge's trace headers on top and `Authentication-Results` fields that
/// claim this host removed (RFC 8601 §5); the number of `Received` fields it had.
fn traced(raw: &[u8], hostname: &str, trace: &str) -> (Vec<u8>, usize) {
    let (headers, body) = split_headers(raw);
    let mut out = Vec::with_capacity(raw.len() + trace.len());
    out.extend_from_slice(trace.as_bytes());
    let mut hops = 0;
    for field in fields(headers) {
        let name = field_name(field);
        if name == "received" {
            hops += 1;
        }
        if name == "authentication-results" {
            let value = String::from_utf8_lossy(
                &field[field.iter().position(|&b| b == b':').map_or(0, |p| p + 1)..],
            )
            .trim_start()
            .to_ascii_lowercase();
            let host = hostname.to_ascii_lowercase();
            if value
                .strip_prefix(&host)
                .is_some_and(|rest| rest.starts_with([';', ' ', '\t', '\r', '\n']))
            {
                continue;
            }
        }
        out.extend_from_slice(field);
    }
    out.extend_from_slice(body);
    (out, hops)
}

async fn deliver(shared: &Shared, state: &State, body: Vec<u8>) -> String {
    let config = &shared.config;
    let ip = state
        .peer
        .map_or(IpAddr::from([0, 0, 0, 0]), |peer| peer.ip());
    let helo = state.helo.clone().unwrap_or_default();
    let mail_from = state.mail_from.clone().unwrap_or_default();
    let checked = shared.checker.check(ip, &helo, &mail_from, &body).await;
    let id = queue_id();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let date = mail_parser::DateTime::from_timestamp(now).to_rfc822();
    let helo_clean: String = helo
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '(' | ')' | ';'))
        .take(255)
        .collect();
    let mut received = format!(
        "Received: from {helo_clean} ([{ip}])\r\n\tby {} (opngw) with {} id {id}",
        config.hostname,
        if state.tls { "ESMTPS" } else { "ESMTP" }
    );
    if let [only] = state.recipients.as_slice() {
        let _ = write!(received, "\r\n\tfor <{only}>");
    }
    let _ = write!(received, "; {date}\r\n");
    let trace = format!("{received}{}", checked.header);
    let (raw, hops) = traced(&body, &config.hostname, &trace);
    if hops > MAX_HOPS {
        return "554 5.4.6 Too many hops, mail loop detected\r\n".to_owned();
    }
    let message = InboundMessage {
        id: id.clone(),
        mail_from,
        recipients: state.recipients.clone(),
        client_ip: ip.to_string(),
        helo,
        tls: state.tls,
        auth: Some(checked.results),
        raw,
    };
    let outcome = match shared.inbound.deliver(message).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::warn!(%error, id, "the control plane cannot take a message");
            return "451 4.3.0 Temporary failure, try again later\r\n".to_owned();
        }
    };
    let verdicts: Vec<Verdict> = outcome
        .recipients
        .into_iter()
        .filter_map(|r| r.verdict)
        .collect();
    tracing::info!(id, recipients = verdicts.len(), "message handled");
    combine(&verdicts, &id)
}

/// One answer to `DATA` for the per-recipient answers: `451` if one failed temporarily, `550`
/// (the first reason) if all were rejected, `250` otherwise.
fn combine(verdicts: &[Verdict], id: &str) -> String {
    if let Some(temporary) = verdicts.iter().find(|v| (400..500).contains(&v.code)) {
        return answer(temporary);
    }
    if !verdicts.is_empty() && verdicts.iter().all(|v| v.code >= 500) {
        return answer(&verdicts[0]);
    }
    if verdicts.is_empty() {
        return "451 4.3.0 Temporary failure, try again later\r\n".to_owned();
    }
    format!("250 2.0.0 OK id={id}\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_mailboxes() {
        assert_eq!(
            path("<a@example.com> SIZE=10"),
            Some(("a@example.com".into(), vec!["SIZE=10".into()]))
        );
        assert_eq!(path("<>"), Some((String::new(), Vec::new())));
        assert_eq!(
            path("<@relay.example:b@example.com>").map(|p| p.0),
            Some("b@example.com".into())
        );
        assert_eq!(path("a@example.com"), None);
        assert_eq!(path("<a b@example.com>"), None);
        assert!(valid_mailbox("a+tag@example.com"));
        assert!(!valid_mailbox("a@localhost"));
        assert!(!valid_mailbox("@example.com"));
        assert!(!valid_mailbox(&format!("{}@example.com", "a".repeat(65))));
    }

    #[test]
    fn trace_headers_replace_forged_results() {
        let raw = b"Received: from a\r\n\tby b; x\r\nAuthentication-Results: mx.example.net; spf=pass\r\nAuthentication-Results: other.example; dkim=pass\r\nSubject: hi\r\n\r\nbody\r\n";
        let (out, hops) = traced(raw, "MX.example.net", "Received: from me\r\n");
        let text = String::from_utf8(out).unwrap();
        assert_eq!(hops, 1);
        assert!(text.starts_with("Received: from me\r\nReceived: from a\r\n\tby b; x\r\n"));
        assert!(!text.contains("mx.example.net; spf=pass"));
        assert!(text.contains("Authentication-Results: other.example; dkim=pass\r\n"));
        assert!(text.ends_with("Subject: hi\r\n\r\nbody\r\n"));
    }

    #[test]
    fn answers_combine() {
        let ok = verdict(250, "2.0.0", "ok");
        let bad = verdict(550, "5.7.1", "no");
        let later = verdict(451, "4.3.0", "later");
        assert!(combine(&[ok.clone(), bad.clone()], "x").starts_with("250 "));
        assert_eq!(
            combine(&[bad.clone(), bad.clone()], "x"),
            "550 5.7.1 no\r\n"
        );
        assert_eq!(combine(&[ok, later, bad], "x"), "451 4.3.0 later\r\n");
        assert!(combine(&[], "x").starts_with("451 "));
    }
}
