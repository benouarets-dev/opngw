//! Sending mail over SMTP (ADR-0049): a bounded queue in memory, a few retries, nothing on disk
//! (mails carry one-time links, which are stored as hashes only).

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters, TlsVersion};
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use serde::Deserialize;
use tokio::sync::{Semaphore, mpsc};

/// Mails that wait at most.
const QUEUE: usize = 1_000;
/// Mails sent at the same time.
const PARALLEL: usize = 4;
/// Pauses before each retry.
const RETRIES: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_mins(2),
];

/// How the connection to the mail server is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// TLS from the first byte (usually port 465).
    Tls,
    /// Upgrade with STARTTLS, required (usually port 587).
    Starttls,
    /// None: development servers only, see [`MailConfig::check`].
    None,
}

/// `[mail]`: the mail server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailConfig {
    /// Host of the mail server.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Protection of the connection.
    pub security: Security,
    /// Sender address; the name is the directory's.
    pub from: String,
    /// User name.
    pub username: Option<String>,
    /// File with the password.
    pub password_file: Option<PathBuf>,
    /// PEM file with an additional certificate authority.
    pub ca: Option<PathBuf>,
}

impl MailConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.host.is_empty() || self.port == 0 {
            return Err("mail.host and mail.port are required");
        }
        if self.from.parse::<Address>().is_err() {
            return Err("mail.from must be an e-mail address");
        }
        if self.username.is_some() != self.password_file.is_some() {
            return Err("mail.username and mail.password_file belong together");
        }
        // A development server: this device, or a container next to it (no domain).
        let local = self.host.parse::<std::net::IpAddr>().map_or_else(
            |_| !self.host.contains('.'),
            |address| address.is_loopback(),
        );
        if self.security == Security::None && (!local || self.username.is_some()) {
            return Err(
                "mail.security \"none\" is for local development servers without credentials",
            );
        }
        Ok(())
    }
}

/// A mail.
#[derive(Clone)]
pub struct Message {
    /// What it is about, for the log (never the address).
    pub kind: &'static str,
    /// Recipient.
    pub to: String,
    /// Name of the sender.
    pub from_name: String,
    /// Subject.
    pub subject: String,
    /// Plain text.
    pub text: String,
    /// The same as HTML.
    pub html: String,
}

impl fmt::Debug for Message {
    /// Without the address and the content (one-time links).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Why a mail was not sent.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct SendError {
    /// Message.
    pub message: String,
    /// Whether trying again is pointless.
    pub permanent: bool,
}

/// Hands mails over to a server.
#[async_trait]
pub trait Transport: Send + Sync + fmt::Debug {
    /// Sends one mail.
    ///
    /// # Errors
    ///
    /// Returns why the server did not take it.
    async fn send(&self, message: &Message) -> Result<(), SendError>;
}

/// SMTP.
#[derive(Debug)]
pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
}

impl Smtp {
    /// The transport of `config`.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the settings or files.
    pub fn new(config: &MailConfig) -> Result<Self, String> {
        config.check()?;
        let read =
            |path: &PathBuf| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let tls = || {
            let mut tls =
                TlsParameters::builder(config.host.clone()).set_min_tls_version(TlsVersion::Tlsv12);
            if let Some(ca) = &config.ca {
                let certificate = Certificate::from_pem(&read(ca)?).map_err(|e| e.to_string())?;
                tls = tls.add_root_certificate(certificate);
            }
            tls.build_rustls().map_err(|e| e.to_string())
        };
        let mode = match config.security {
            Security::Tls => Tls::Wrapper(tls()?),
            Security::Starttls => Tls::Required(tls()?),
            Security::None => Tls::None,
        };
        let from: Address = config.from.parse().map_err(|_| "mail.from".to_owned())?;
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port)
            .tls(mode)
            .timeout(Some(Duration::from_secs(20)))
            .hello_name(lettre::transport::smtp::extension::ClientId::Domain(
                from.domain().to_owned(),
            ));
        if let (Some(user), Some(file)) = (&config.username, &config.password_file) {
            let password = String::from_utf8(read(file)?)
                .map_err(|_| format!("{}: not text", file.display()))?;
            builder = builder.credentials(Credentials::new(
                user.clone(),
                password.trim_end_matches(['\r', '\n']).to_owned(),
            ));
        }
        Ok(Self {
            transport: builder.build(),
            from,
        })
    }
}

#[async_trait]
impl Transport for Smtp {
    async fn send(&self, message: &Message) -> Result<(), SendError> {
        let permanent = |e: &dyn fmt::Display| SendError {
            message: e.to_string(),
            permanent: true,
        };
        let to: Address = message.to.parse().map_err(|e| permanent(&e))?;
        let mail = lettre::Message::builder()
            .from(Mailbox::new(
                Some(message.from_name.clone()),
                self.from.clone(),
            ))
            .to(Mailbox::new(None, to))
            .subject(&message.subject)
            // Automatic answers (out of office) are not wanted.
            .header(AutoSubmitted)
            .multipart(MultiPart::alternative_plain_html(
                message.text.clone(),
                message.html.clone(),
            ))
            .map_err(|e| permanent(&e))?;
        self.transport
            .send(mail)
            .await
            .map(|_| ())
            .map_err(|e| SendError {
                permanent: e.is_permanent(),
                message: e.to_string(),
            })
    }
}

/// `Auto-Submitted: auto-generated` (RFC 3834).
#[derive(Debug, Clone, Copy)]
struct AutoSubmitted;

impl lettre::message::header::Header for AutoSubmitted {
    fn name() -> lettre::message::header::HeaderName {
        lettre::message::header::HeaderName::new_from_ascii_str("Auto-Submitted")
    }

    fn parse(_: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self)
    }

    fn display(&self) -> lettre::message::header::HeaderValue {
        lettre::message::header::HeaderValue::new(Self::name(), "auto-generated".to_owned())
    }
}

/// Queue of mails; sending never waits for the mail server.
#[derive(Debug, Clone)]
pub struct Mailer(mpsc::Sender<Message>);

impl Mailer {
    /// Starts the queue; it ends when the last clone is dropped.
    #[must_use]
    pub fn start(transport: Arc<dyn Transport>) -> Self {
        let (sender, receiver) = mpsc::channel(QUEUE);
        tokio::spawn(run(receiver, transport));
        Self(sender)
    }

    /// Queues a mail; `false` if the queue is full.
    #[must_use]
    pub fn send(&self, message: Message) -> bool {
        let kind = message.kind;
        let queued = self.0.try_send(message).is_ok();
        if !queued {
            tracing::error!(kind, "mail not sent: the queue is full");
        }
        queued
    }
}

async fn run(mut queue: mpsc::Receiver<Message>, transport: Arc<dyn Transport>) {
    let slots = Arc::new(Semaphore::new(PARALLEL));
    while let Some(message) = queue.recv().await {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        let transport = Arc::clone(&transport);
        tokio::spawn(async move {
            deliver(&*transport, &message, &RETRIES).await;
            drop(slot);
        });
    }
}

async fn deliver(transport: &dyn Transport, message: &Message, pauses: &[Duration]) {
    let mut pauses = pauses.iter();
    loop {
        match transport.send(message).await {
            Ok(()) => {
                tracing::info!(kind = message.kind, "mail sent");
                return;
            }
            Err(error) => {
                let pause = (!error.permanent).then(|| pauses.next()).flatten();
                let Some(pause) = pause else {
                    tracing::error!(
                        kind = message.kind,
                        permanent = error.permanent,
                        "mail not sent"
                    );
                    return;
                };
                tracing::warn!(kind = message.kind, "mail not sent yet, trying again");
                tokio::time::sleep(*pause).await;
            }
        }
    }
}

/// Keeps mails instead of sending them (tests).
#[derive(Debug, Default)]
pub struct Recorder(std::sync::Mutex<Vec<Message>>);

impl Recorder {
    /// Takes the mails received so far.
    pub fn take(&self) -> Vec<Message> {
        std::mem::take(
            &mut self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

#[async_trait]
impl Transport for Recorder {
    async fn send(&self, message: &Message) -> Result<(), SendError> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(message.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(host: &str, security: Security) -> MailConfig {
        MailConfig {
            host: host.into(),
            port: 1025,
            security,
            from: "no-reply@example.com".into(),
            username: None,
            password_file: None,
            ca: None,
        }
    }

    #[test]
    fn plain_text_connections_are_for_development_only() {
        for host in ["127.0.0.1", "::1", "localhost", "mailpit"] {
            assert_eq!(config(host, Security::None).check(), Ok(()), "{host}");
        }
        for host in ["mail.example.com", "10.0.0.5"] {
            assert!(config(host, Security::None).check().is_err(), "{host}");
            assert_eq!(config(host, Security::Starttls).check(), Ok(()), "{host}");
        }
        let mut credentials = config("localhost", Security::None);
        credentials.username = Some("a".into());
        assert!(credentials.check().is_err());
        credentials.password_file = Some("pw".into());
        assert!(credentials.check().is_err());
    }

    /// Fails `failures` times.
    #[derive(Debug)]
    struct Flaky {
        failures: std::sync::atomic::AtomicUsize,
        permanent: bool,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl Transport for Flaky {
        async fn send(&self, _: &Message) -> Result<(), SendError> {
            use std::sync::atomic::Ordering::SeqCst;
            self.calls.fetch_add(1, SeqCst);
            let left = self.failures.load(SeqCst);
            if left == 0 {
                return Ok(());
            }
            self.failures.store(left - 1, SeqCst);
            Err(SendError {
                message: "no".into(),
                permanent: self.permanent,
            })
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn temporary_errors_are_retried() {
        use std::sync::atomic::Ordering::SeqCst;
        for (failures, permanent, calls) in
            [(0, false, 1), (2, false, 3), (9, false, 4), (9, true, 1)]
        {
            let flaky = Flaky {
                failures: failures.into(),
                permanent,
                calls: 0.into(),
            };
            let message = Message {
                kind: "test",
                to: "a@example.com".into(),
                from_name: String::new(),
                subject: String::new(),
                text: String::new(),
                html: String::new(),
            };
            deliver(&flaky, &message, &[Duration::ZERO; 3]).await;
            assert_eq!(flaky.calls.load(SeqCst), calls);
        }
    }

    /// A minimal SMTP server receives what was queued.
    #[tokio::test]
    async fn mails_reach_an_smtp_server() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"220 test\r\n").await.unwrap();
            let mut received = String::new();
            let mut data = false;
            while let Ok(Some(line)) = lines.next_line().await {
                received.push_str(&line);
                received.push('\n');
                let answer: &[u8] = if data {
                    if line != "." {
                        continue;
                    }
                    write.write_all(b"250 queued\r\n").await.unwrap();
                    break;
                } else if line == "DATA" {
                    data = true;
                    b"354 go\r\n"
                } else {
                    b"250 ok\r\n"
                };
                write.write_all(answer).await.unwrap();
            }
            received
        });
        let mut settings = config("127.0.0.1", Security::None);
        settings.port = port;
        let mailer = Mailer::start(Arc::new(Smtp::new(&settings).unwrap()));
        assert!(mailer.send(Message {
            kind: "test",
            to: "mara@customer.example".into(),
            from_name: "Manduo \"ID\"\r\nBcc: x@example.com".into(),
            subject: "Grüße\r\nBcc: x@example.com".into(),
            text: "Hallo".into(),
            html: "<p>Hallo</p>".into(),
        }));
        let received = server.await.unwrap();
        assert!(received.contains("MAIL FROM:<no-reply@example.com>"));
        assert!(received.contains("RCPT TO:<mara@customer.example>"));
        assert!(received.contains("Auto-Submitted: auto-generated"));
        // Line breaks in names and subjects do not become headers.
        assert!(!received.contains("\nBcc:"), "{received}");
    }
}
