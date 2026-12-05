//! An in-process MX for direct delivery tests (ADR-0123): answers RCPT as scripted per recipient,
//! offers STARTTLS with a given certificate, and records what it received.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A message the MX accepted.
#[derive(Debug, Clone)]
pub struct Received {
    pub from: String,
    pub to: Vec<String>,
    pub data: String,
    pub tls: bool,
}

#[derive(Default)]
struct State {
    /// Replies to `RCPT TO` per address, used up in order; then `250`.
    rcpt: HashMap<String, VecDeque<String>>,
    received: Vec<Received>,
    connections: usize,
}

/// The MX.
#[derive(Clone)]
pub struct FakeMx {
    pub address: SocketAddr,
    state: Arc<Mutex<State>>,
}

impl FakeMx {
    /// An MX on 127.0.0.1; with `tls`, it offers STARTTLS.
    pub async fn start(tls: Option<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let acceptor = tls.map(|c| tokio_rustls::TlsAcceptor::from(Arc::new(c)));
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                shared.lock().unwrap().connections += 1;
                let state = Arc::clone(&shared);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = session(Box::new(stream), state, acceptor).await;
                });
            }
        });
        Self { address, state }
    }

    /// The next answers to `RCPT TO:<address>`.
    pub fn answer(&self, address: &str, replies: &[&str]) {
        self.state.lock().unwrap().rcpt.insert(
            address.to_owned(),
            replies.iter().map(|r| (*r).to_owned()).collect(),
        );
    }

    /// What arrived so far (taken).
    pub fn take(&self) -> Vec<Received> {
        std::mem::take(&mut self.state.lock().unwrap().received)
    }

    /// Connections accepted.
    pub fn connections(&self) -> usize {
        self.state.lock().unwrap().connections
    }
}

async fn session(
    stream: Box<dyn Io>,
    state: Arc<Mutex<State>>,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
) -> std::io::Result<()> {
    let mut c = BufReader::new(stream);
    let mut tls = false;
    c.get_mut().write_all(b"220 mx.test ESMTP fake\r\n").await?;
    let mut from = String::new();
    let mut to = Vec::new();
    loop {
        let mut line = String::new();
        if c.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let upper = line.to_ascii_uppercase();
        let reply: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let starttls = if acceptor.is_some() && !tls {
                "250-STARTTLS\r\n"
            } else {
                ""
            };
            format!("250-mx.test\r\n250-8BITMIME\r\n{starttls}250 SMTPUTF8\r\n")
        } else if upper.starts_with("STARTTLS") {
            let Some(acceptor) = acceptor.clone().filter(|_| !tls) else {
                c.get_mut().write_all(b"502 5.5.1 no\r\n").await?;
                continue;
            };
            c.get_mut().write_all(b"220 2.0.0 go ahead\r\n").await?;
            let inner = c.into_inner();
            let secured = acceptor.accept(inner).await?;
            c = BufReader::new(Box::new(secured) as Box<dyn Io>);
            tls = true;
            continue;
        } else if upper.starts_with("MAIL FROM:") {
            from = address(&line);
            to.clear();
            "250 2.1.0 ok\r\n".into()
        } else if upper.starts_with("RCPT TO:") {
            let rcpt = address(&line);
            let scripted = state
                .lock()
                .unwrap()
                .rcpt
                .get_mut(&rcpt)
                .and_then(VecDeque::pop_front);
            let reply = scripted.unwrap_or_else(|| "250 2.1.5 ok".into());
            if reply.starts_with('2') {
                to.push(rcpt);
            }
            format!("{reply}\r\n")
        } else if upper.starts_with("DATA") {
            c.get_mut().write_all(b"354 go on\r\n").await?;
            let mut data = String::new();
            loop {
                let mut part = String::new();
                if c.read_line(&mut part).await? == 0 {
                    return Ok(());
                }
                if part == ".\r\n" {
                    break;
                }
                data.push_str(&part);
            }
            state.lock().unwrap().received.push(Received {
                from: from.clone(),
                to: std::mem::take(&mut to),
                data,
                tls,
            });
            "250 2.0.0 queued as 42\r\n".into()
        } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
            to.clear();
            "250 2.0.0 ok\r\n".into()
        } else if upper.starts_with("QUIT") {
            c.get_mut().write_all(b"221 2.0.0 bye\r\n").await?;
            return Ok(());
        } else {
            "502 5.5.2 not implemented\r\n".into()
        };
        c.get_mut().write_all(reply.as_bytes()).await?;
    }
}

fn address(line: &str) -> String {
    line.split_once('<')
        .and_then(|(_, rest)| rest.split_once('>'))
        .map_or_default(|(a, _)| a.to_owned())
}

/// A CA and a certificate of `host` signed by it: (CA PEM, server config).
pub fn tls_for(host: &str) -> (String, rustls::ServerConfig) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![host.to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    (ca.pem(), config)
}
