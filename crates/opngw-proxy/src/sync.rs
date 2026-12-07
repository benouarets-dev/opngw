//! Sync API client: receives signed snapshots from the control plane and activates them
//! (PLAN §3.5). The last valid snapshot is kept on disk, so a restarted node serves traffic even
//! while the control plane is unreachable (static stability).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_core::auth::IdentityKey;
use opngw_core::config::SyncClientConfig;
use opngw_core::snapshot::{ListenerCertificate, RoutingSnapshot};
use opngw_proto::sync::sync_client::SyncClient;
use opngw_proto::sync::{ReportRequest, SubscribeRequest};
use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::sync::watch;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, Channel, ClientTlsConfig};

use crate::routing::Routing;

const SNAPSHOT_FILE: &str = "snapshot.json";
const CLIENT_CERT_FILE: &str = "upstream-client.pem";
const CLIENT_KEY_FILE: &str = "upstream-client.key";
const NODE_CERT_FILE: &str = "node-identity.pem";
const NODE_KEY_FILE: &str = "node-identity.key";
/// How often the client certificate is checked for renewal.
const CERT_CHECK: Duration = Duration::from_secs(3600);
const SIGNATURE_FILE: &str = "snapshot.sig";
/// Private keys of listener certificates (mode 0600), one file per certificate and chain.
const LISTENER_DIR: &str = "listener";
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Errors of the sync client.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// Configuration or local files are invalid.
    #[error("{0}")]
    Setup(String),
    /// Connection or RPC failure (retried).
    #[error("sync API: {0}")]
    Transport(String),
}

/// Verifies snapshot signatures with the pinned public key of the control plane.
#[derive(Debug, Clone)]
pub struct Verifier {
    key: Vec<u8>,
}

impl Verifier {
    /// Parses the base64 public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the key is not 32 bytes of base64.
    pub fn new(base64_key: &str) -> Result<Self, SyncError> {
        let key = STANDARD
            .decode(base64_key.trim())
            .map_err(|e| SyncError::Setup(format!("sync.signing_key: {e}")))?;
        if key.len() != 32 {
            return Err(SyncError::Setup(
                "sync.signing_key must be an Ed25519 public key (32 bytes)".into(),
            ));
        }
        Ok(Self { key })
    }

    /// Verifies the signature over `bytes` and parses the snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature is invalid or the snapshot does not validate.
    pub fn open(&self, bytes: &[u8], signature: &[u8]) -> Result<RoutingSnapshot, String> {
        UnparsedPublicKey::new(&ED25519, &self.key)
            .verify(bytes, signature)
            .map_err(|_| "invalid signature".to_owned())?;
        RoutingSnapshot::from_json(bytes).map_err(|e| e.to_string())
    }
}

/// Error message including all sources (tonic hides the cause, e.g. a TLS problem, behind
/// "transport error").
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        let message = e.to_string();
        if !text.ends_with(&message) {
            text.push_str(": ");
            text.push_str(&message);
        }
        source = e.source();
    }
    text
}

/// Writes a file atomically (temporary file + rename).
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

fn persist(dir: &Path, bytes: &[u8], signature: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    // Signature first: a crash between both writes leaves a mismatch that is rejected on load.
    write_atomic(&dir.join(SIGNATURE_FILE), signature)?;
    write_atomic(&dir.join(SNAPSHOT_FILE), bytes)
}

/// Validity of a PEM certificate as Unix times (not before, not after).
fn validity(chain_pem: &str) -> Option<(i64, i64)> {
    use rustls_pki_types::pem::PemObject;
    let der = rustls_pki_types::CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()?
        .ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    Some((
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    ))
}

/// Whether the certificate should be renewed: less than a third of its lifetime left.
fn needs_renewal(chain_pem: Option<&str>) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    chain_pem
        .and_then(validity)
        .is_none_or(|(from, to)| (to - now) * 3 < to - from)
}

/// Loads the persisted client certificate into the upstream TLS client.
/// The two certificates a node requests over the sync API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Client certificate for mTLS to targets (tenant CA).
    Upstream,
    /// Node identity for node-to-node mTLS (infrastructure CA).
    Node,
}

impl Purpose {
    const fn files(self) -> (&'static str, &'static str) {
        match self {
            Self::Upstream => (CLIENT_CERT_FILE, CLIENT_KEY_FILE),
            Self::Node => (NODE_CERT_FILE, NODE_KEY_FILE),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Upstream => "",
            Self::Node => "node",
        }
    }

    fn install(self, routing: &Routing, chain: &str, key: &str) -> Result<(), String> {
        match self {
            Self::Upstream => routing
                .upstream()
                .set_identity(chain, key)
                .map_err(|e| e.to_string()),
            Self::Node => {
                let certified = crate::certs::certified_key(chain, key)?;
                routing.node_identity().set(Arc::new(certified));
                Ok(())
            }
        }
    }
}

/// Installs a persisted certificate (restart while the control plane is unreachable).
fn restore_cert(dir: &Path, routing: &Routing, purpose: Purpose) -> Option<String> {
    let (cert_file, key_file) = purpose.files();
    let chain = std::fs::read_to_string(dir.join(cert_file)).ok()?;
    let key = std::fs::read_to_string(dir.join(key_file)).ok()?;
    match purpose.install(routing, &chain, &key) {
        Ok(()) => Some(chain),
        Err(err) => {
            tracing::warn!(error = %err, ?purpose, "ignoring persisted certificate");
            None
        }
    }
}

async fn certify(
    session: &mut Session,
    dir: &Path,
    routing: &Routing,
    purpose: Purpose,
) -> Result<String, SyncError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| SyncError::Setup(e.to_string()))?;
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())
        .and_then(|p| p.serialize_request(&key))
        .and_then(|r| r.pem())
        .map_err(|e| SyncError::Setup(e.to_string()))?;
    let request = session.request(opngw_proto::sync::CertifyRequest {
        csr_pem: csr,
        purpose: purpose.name().to_owned(),
    });
    let chain = session
        .client
        .certify(request)
        .await
        .map_err(|s| SyncError::Transport(chain(&s)))?
        .into_inner()
        .chain_pem;
    let key_pem = key.serialize_pem();
    purpose
        .install(routing, &chain, &key_pem)
        .map_err(SyncError::Setup)?;
    let (cert_file, key_file) = purpose.files();
    std::fs::create_dir_all(dir).map_err(|e| SyncError::Setup(e.to_string()))?;
    write_private(&dir.join(key_file), key_pem.as_bytes())
        .map_err(|e| SyncError::Setup(e.to_string()))?;
    write_atomic(&dir.join(cert_file), chain.as_bytes())
        .map_err(|e| SyncError::Setup(e.to_string()))?;
    tracing::info!(?purpose, "certificate issued");
    Ok(chain)
}

/// Renews both certificates of the node where needed.
async fn renew(
    session: &mut Session,
    dir: &Path,
    routing: &Routing,
    (client_cert, node_cert): (&mut Option<String>, &mut Option<String>),
) {
    ensure_cert(session, dir, routing, Purpose::Upstream, client_cert).await;
    ensure_cert(session, dir, routing, Purpose::Node, node_cert).await;
}

/// Requests or renews a certificate when none is installed or a third of its lifetime is left.
async fn ensure_cert(
    session: &mut Session,
    dir: &Path,
    routing: &Routing,
    purpose: Purpose,
    current: &mut Option<String>,
) {
    if !needs_renewal(current.as_deref()) {
        return;
    }
    match certify(session, dir, routing, purpose).await {
        Ok(chain) => *current = Some(chain),
        Err(err) => tracing::info!(error = %err, ?purpose, "no certificate yet"),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

/// Key file of a listener certificate; the chain hash in the name makes a renewed certificate
/// (new key, same id) use a new file.
fn listener_key_path(dir: &Path, cert: &ListenerCertificate) -> PathBuf {
    let hash = digest(&SHA256, cert.chain_pem.as_bytes());
    let short = hash.as_ref()[..8].iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
        out
    });
    dir.join(LISTENER_DIR)
        .join(format!("{}-{short}.key", cert.id))
}

/// Activates the listener certificates of a snapshot. Keys come from the state directory or, if
/// missing and connected, from the control plane. Certificates without a usable key are skipped
/// (their hosts get the default certificate); key files of removed certificates are deleted.
async fn install_listener_certs(
    mut session: Option<&mut Session>,
    dir: &Path,
    routing: &Routing,
    certs: &[ListenerCertificate],
) {
    let mut entries = Vec::new();
    let mut keep = Vec::new();
    for cert in certs {
        let path = listener_key_path(dir, cert);
        let key = match std::fs::read_to_string(&path) {
            Ok(key) => Some(key),
            Err(_) => match session.as_deref_mut() {
                Some(session) => fetch_listener_key(session, &path, &cert.id).await,
                None => None,
            },
        };
        keep.push(path);
        let Some(key) = key else { continue };
        match crate::certs::certified_key(&cert.chain_pem, &key) {
            Ok(certified) => entries.push((cert.hosts.clone(), Arc::new(certified))),
            Err(err) => {
                tracing::warn!(certificate = %cert.id, error = %err, "unusable listener certificate");
            }
        }
    }
    let installed = entries.len();
    routing.listener().set(entries);
    if let Ok(files) = std::fs::read_dir(dir.join(LISTENER_DIR)) {
        for file in files.flatten() {
            if !keep.contains(&file.path()) {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }
    if !certs.is_empty() {
        tracing::info!(
            installed,
            total = certs.len(),
            "listener certificates active"
        );
    }
}

async fn fetch_listener_key(session: &mut Session, path: &Path, id: &str) -> Option<String> {
    let request = session.request(opngw_proto::sync::ListenerKeyRequest { id: id.to_owned() });
    match session.client.listener_key(request).await {
        Ok(response) => {
            let key = response.into_inner().key_pem;
            let stored = path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| write_private(path, key.as_bytes()));
            if let Err(err) = stored {
                tracing::warn!(error = %err, "cannot store listener key");
            }
            Some(key)
        }
        Err(status) => {
            tracing::warn!(certificate = id, error = %chain(&status), "cannot fetch listener key");
            None
        }
    }
}

/// Directory with the introspection client secrets (one file per `secret_id`, mode 0600).
const SECRETS_DIR: &str = "secrets";

/// Makes the introspection secrets of a snapshot, and the read keys of its public buckets
/// (ADR-0127), available: from the state directory or, if missing and connected, from the control
/// plane. Secrets no longer referenced are forgotten and their files deleted.
async fn install_introspection_secrets(
    mut session: Option<&mut Session>,
    dir: &Path,
    routing: &Routing,
    snapshot: &RoutingSnapshot,
) {
    let ids: Vec<&str> = snapshot
        .directories
        .iter()
        .filter_map(|d| d.introspection.as_ref())
        .map(|i| i.secret_id.as_str())
        .chain(
            snapshot
                .routes
                .iter()
                .filter_map(|r| r.bucket.as_ref())
                .map(|b| b.secret_id.as_str()),
        )
        // The TURN master of the edges' relay (ADR-0154).
        .chain(snapshot.turn.as_ref().map(|t| t.secret_id.as_str()))
        // Used as a file name: only the ids the control plane generates (hex).
        .filter(|id| !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    let secrets = routing.secrets();
    for id in &ids {
        if secrets.contains(id) {
            continue;
        }
        let path = dir.join(SECRETS_DIR).join(id);
        let secret = match std::fs::read_to_string(&path) {
            Ok(secret) => Some(secret),
            Err(_) => match session.as_deref_mut() {
                Some(session) => fetch_introspection_secret(session, &path, id).await,
                None => None,
            },
        };
        if let Some(secret) = secret {
            secrets.insert(id, &secret);
        }
    }
    secrets.retain(&ids);
    if let Ok(files) = std::fs::read_dir(dir.join(SECRETS_DIR)) {
        for file in files.flatten() {
            if !ids.iter().any(|id| file.file_name() == *id) {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }
}

async fn fetch_introspection_secret(
    session: &mut Session,
    path: &Path,
    id: &str,
) -> Option<String> {
    let request = session.request(opngw_proto::sync::IntrospectionSecretRequest {
        secret_id: id.to_owned(),
    });
    match session.client.introspection_secret(request).await {
        Ok(response) => {
            let secret = response.into_inner().secret;
            let stored = path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| write_private(path, secret.as_bytes()));
            if let Err(err) = stored {
                tracing::warn!(error = %err, "cannot store introspection secret");
            }
            Some(secret)
        }
        Err(status) => {
            tracing::warn!(secret_id = id, error = %chain(&status), "cannot fetch introspection secret");
            None
        }
    }
}

/// The configuration a node runs: base for deltas and for reports.
#[derive(Debug, Clone)]
struct Active {
    version: u64,
    sha256: Vec<u8>,
    bytes: Vec<u8>,
}

impl Active {
    fn new(version: u64, bytes: Vec<u8>) -> Self {
        Self {
            version,
            sha256: digest(&SHA256, &bytes).as_ref().to_vec(),
            bytes,
        }
    }
}

/// Rebuilds the snapshot bytes from a delta against the active configuration.
fn rebuild(active: Option<&Active>, delta: &opngw_proto::sync::Delta) -> Result<Vec<u8>, String> {
    use opngw_core::delta::{Op, apply};
    use opngw_proto::sync::delta_op;
    let base = active
        .filter(|a| a.version == delta.base_version)
        .ok_or_else(|| {
            format!(
                "delta against version {} that is not active",
                delta.base_version
            )
        })?;
    let ops = delta
        .ops
        .iter()
        .map(|op| match &op.op {
            Some(delta_op::Op::Copy(c)) => Ok(Op::Copy {
                offset: usize::try_from(c.offset).map_err(|_| "offset too large")?,
                len: usize::try_from(c.length).map_err(|_| "length too large")?,
            }),
            Some(delta_op::Op::Insert(bytes)) => Ok(Op::Insert(bytes.clone())),
            None => Err("empty delta operation"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    apply(&base.bytes, &ops)
}

/// Loads and activates the persisted snapshot, if present and validly signed.
async fn restore(dir: &Path, verifier: &Verifier, routing: &Routing) -> Option<Active> {
    let bytes = std::fs::read(dir.join(SNAPSHOT_FILE)).ok()?;
    let signature = std::fs::read(dir.join(SIGNATURE_FILE)).ok()?;
    match verifier.open(&bytes, &signature) {
        Ok(snapshot) => {
            if let Err(err) = routing.apply(&snapshot) {
                tracing::warn!(error = %err, "ignoring persisted configuration");
                return None;
            }
            install_listener_certs(None, dir, routing, &snapshot.listener_certificates).await;
            install_introspection_secrets(None, dir, routing, &snapshot).await;
            tracing::info!(
                version = snapshot.version,
                "restored last known configuration"
            );
            Some(Active::new(snapshot.version, bytes))
        }
        Err(err) => {
            tracing::warn!(error = %err, "ignoring persisted configuration");
            None
        }
    }
}

struct Session {
    client: SyncClient<Channel>,
    token: MetadataValue<tonic::metadata::Ascii>,
}

impl Session {
    async fn connect(config: &SyncClientConfig) -> Result<Self, SyncError> {
        let path = config.token_path();
        let token = std::fs::read_to_string(&path)
            .map_err(|e| SyncError::Setup(format!("{}: {e}", path.display())))?;
        Self::open(config, &token).await
    }

    /// Connects with `bearer` (node token, or setup key for joining).
    async fn open(config: &SyncClientConfig, bearer: &str) -> Result<Self, SyncError> {
        let (channel, token) = channel(config, bearer).await?;
        Ok(Self {
            client: SyncClient::new(channel),
            token,
        })
    }

    /// Subscribes from `known_version`, reporting what this node advertises.
    async fn subscribe(
        &mut self,
        known_version: u64,
        accept_deltas: bool,
        advertise: &Advertise,
    ) -> Result<tonic::Streaming<opngw_proto::sync::ConfigUpdate>, SyncError> {
        let request = self.request(SubscribeRequest {
            accept_deltas,
            known_version,
            software_version: opngw_core::VERSION.to_owned(),
            identity_keys: advertise
                .identity
                .iter()
                .map(|identity| opngw_proto::sync::IdentityKey {
                    kid: identity.kid.clone(),
                    x: identity.x.clone(),
                })
                .collect(),
            edge_address: advertise.edge_address.clone().unwrap_or_default(),
        });
        self.client
            .subscribe(request)
            .await
            .map(tonic::Response::into_inner)
            .map_err(|s| SyncError::Transport(chain(&s)))
    }

    /// Asks for a rotated token; stores and uses it. Returns whether the certificates should be
    /// renewed now.
    async fn rotate(&mut self, token_path: &Path) -> bool {
        let request = self.request(opngw_proto::sync::RotateRequest {});
        let response = match self.client.rotate(request).await {
            Ok(r) => r.into_inner(),
            Err(status) => {
                tracing::debug!(error = %chain(&status), "rotation check failed");
                return false;
            }
        };
        if !response.token.is_empty() {
            // The current token stays valid until the new one is used: switch only once stored.
            match bearer_value(&response.token).and_then(|value| {
                write_private(token_path, response.token.as_bytes())
                    .map_err(|e| SyncError::Setup(format!("{}: {e}", token_path.display())))?;
                Ok(value)
            }) {
                Ok(value) => {
                    self.token = value;
                    tracing::info!("node token rotated");
                }
                Err(err) => tracing::error!(error = %err, "cannot store the rotated node token"),
            }
        }
        response.renew_certificates
    }

    fn request<T>(&self, message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request
            .metadata_mut()
            .insert("authorization", self.token.clone());
        request
    }

    async fn report(&mut self, version: u64, sha256: Vec<u8>, result: Result<(), String>) {
        let (ok, error) = match result {
            Ok(()) => (true, String::new()),
            Err(e) => (false, e),
        };
        let request = self.request(ReportRequest {
            version,
            sha256,
            ok,
            error,
            software_version: opngw_core::VERSION.to_owned(),
        });
        if let Err(status) = self.client.report(request).await {
            tracing::warn!(error = %status, "cannot report configuration status");
        }
    }
}

/// A channel to the control plane's node port and the `authorization` value for `bearer`.
async fn channel(
    config: &SyncClientConfig,
    bearer: &str,
) -> Result<(Channel, MetadataValue<tonic::metadata::Ascii>), SyncError> {
    // Retried: in containers the control plane may write this file after the node started.
    let ca = std::fs::read(&config.ca)
        .map_err(|e| SyncError::Transport(format!("{}: {e}", config.ca.display())))?;
    let token = bearer_value(bearer)?;
    let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
    if let Some(name) = &config.server_name {
        tls = tls.domain_name(name.clone());
    }
    let channel = Channel::from_shared(config.endpoint.clone())
        .map_err(|e| SyncError::Setup(format!("sync.endpoint: {e}")))?
        .tls_config(tls)
        .map_err(|e| SyncError::Setup(format!("sync TLS: {e}")))?
        .connect_timeout(Duration::from_secs(10))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .connect()
        .await
        .map_err(|e| SyncError::Transport(chain(&e)))?;
    Ok((channel, token))
}

/// A channel to the control plane authenticated with the node's token (other node APIs than
/// `Sync`, e.g. the mail API of ADR-0111).
///
/// # Errors
///
/// Returns why the token cannot be read or the control plane cannot be reached.
pub async fn node_channel(
    config: &SyncClientConfig,
) -> Result<(Channel, MetadataValue<tonic::metadata::Ascii>), SyncError> {
    let path = config.token_path();
    let token = std::fs::read_to_string(&path)
        .map_err(|e| SyncError::Setup(format!("{}: {e}", path.display())))?;
    channel(config, &token).await
}

fn bearer_value(secret: &str) -> Result<MetadataValue<tonic::metadata::Ascii>, SyncError> {
    MetadataValue::try_from(format!("Bearer {}", secret.trim()))
        .map_err(|_| SyncError::Setup("node token contains invalid characters".into()))
}

/// The control plane's public key received on join (when the configuration has none).
const SIGNING_KEY_FILE: &str = "signing.key";
/// How often the node asks whether its token is due for rotation.
const ROTATE_CHECK: Duration = Duration::from_mins(1);

/// The setup key from `sync.setup_key_file` or `OPNGW_SETUP_KEY`.
fn setup_key(config: &SyncClientConfig) -> Result<Option<String>, SyncError> {
    if let Some(path) = &config.setup_key_file {
        let key = std::fs::read_to_string(path)
            .map_err(|e| SyncError::Setup(format!("{}: {e}", path.display())))?;
        return Ok(Some(key.trim().to_owned()));
    }
    Ok(std::env::var("OPNGW_SETUP_KEY")
        .ok()
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty()))
}

/// The name a joining node suggests: `sync.node_name` or the host name.
fn suggested_name(config: &SyncClientConfig) -> String {
    config
        .node_name
        .clone()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "node".to_owned())
}

/// Joins with a setup key: stores the node token and, if the configuration pins none, the
/// control plane's public key. Retries connection failures; an invalid key is final.
async fn join(
    config: &SyncClientConfig,
    key: &str,
    stop: &mut watch::Receiver<bool>,
) -> Result<(), SyncError> {
    let mut backoff = Duration::from_secs(1);
    let response = loop {
        let attempt = async {
            let mut session = Session::open(config, key).await?;
            let request = session.request(opngw_proto::sync::JoinRequest {
                name: suggested_name(config),
                software_version: opngw_core::VERSION.to_owned(),
            });
            session
                .client
                .join(request)
                .await
                .map(tonic::Response::into_inner)
                .map_err(|status| match status.code() {
                    tonic::Code::Unauthenticated => SyncError::Setup(status.message().to_owned()),
                    _ => SyncError::Transport(chain(&status)),
                })
        };
        match attempt.await {
            Ok(response) => break response,
            Err(SyncError::Setup(err)) => return Err(SyncError::Setup(err)),
            Err(err) => tracing::warn!(error = %err, retry_in = ?backoff, "cannot join yet"),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return Err(SyncError::Setup("stopped".into())),
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    };
    if let Some(pinned) = &config.signing_key
        && pinned.trim() != response.signing_key
    {
        return Err(SyncError::Setup(
            "the control plane's signing key differs from sync.signing_key".into(),
        ));
    }
    std::fs::create_dir_all(&config.state_dir).map_err(|e| SyncError::Setup(e.to_string()))?;
    write_atomic(
        &config.state_dir.join(SIGNING_KEY_FILE),
        response.signing_key.as_bytes(),
    )
    .map_err(|e| SyncError::Setup(e.to_string()))?;
    let path = config.token_path();
    write_private(&path, response.token.as_bytes())
        .map_err(|e| SyncError::Setup(format!("{}: {e}", path.display())))?;
    tracing::info!(
        node = %response.name,
        role = %response.role,
        region = %response.region,
        approved = response.approved,
        "joined the cluster"
    );
    if !response.approved {
        tracing::warn!("waiting for approval of this node in the console");
    }
    Ok(())
}

/// The snapshot key of the control plane, joining first if the node has no token yet.
async fn credentials(
    config: &SyncClientConfig,
    stop: &mut watch::Receiver<bool>,
) -> Result<Verifier, SyncError> {
    if !config.token_path().exists() {
        let key = setup_key(config)?.ok_or_else(|| {
            SyncError::Setup(format!(
                "no node token at {} and no setup key (sync.setup_key_file or OPNGW_SETUP_KEY)",
                config.token_path().display()
            ))
        })?;
        join(config, &key, stop).await?;
    }
    let key = match &config.signing_key {
        Some(key) => key.clone(),
        None => std::fs::read_to_string(config.state_dir.join(SIGNING_KEY_FILE)).map_err(|_| {
            SyncError::Setup("sync.signing_key is not set and the node has not joined".into())
        })?,
    };
    Verifier::new(&key)
}

/// What a node reports when it subscribes.
#[derive(Debug, Clone, Default)]
pub struct Advertise {
    /// Public key of the identity header signer (gateways).
    pub identity: Option<IdentityKey>,
    /// Edge listener `host:port` (gateways with an edge listener; `:port` = connecting address).
    pub edge_address: Option<String>,
}

/// Runs the sync client until `stop` changes: restore, connect, apply updates, reconnect with
/// exponential backoff.
pub async fn run(
    config: SyncClientConfig,
    routing: Arc<Routing>,
    advertise: Advertise,
    mut stop: watch::Receiver<bool>,
) {
    let verifier = match credentials(&config, &mut stop).await {
        Ok(v) => v,
        Err(err) => {
            tracing::error!(error = %err, "sync disabled");
            return;
        }
    };
    // Both gateways and edges open the query stream so cache purge broadcasts reach L1 and L2.
    tokio::spawn(run_queries(
        config.clone(),
        Arc::clone(&routing),
        stop.clone(),
    ));
    if !routing.is_edge() {
        tokio::spawn(run_wakes(
            config.clone(),
            Arc::clone(&routing),
            stop.clone(),
        ));
    }
    let state_dir: PathBuf = config.state_dir.clone();
    let mut active = restore(&state_dir, &verifier, &routing).await;
    let mut client_cert = restore_cert(&state_dir, &routing, Purpose::Upstream);
    let mut node_cert = restore_cert(&state_dir, &routing, Purpose::Node);
    let mut full_next = false;
    let mut backoff = Duration::from_secs(1);
    loop {
        let mut connection = Connection {
            active: &mut active,
            client_cert: &mut client_cert,
            node_cert: &mut node_cert,
            full_next: &mut full_next,
        };
        let result = tokio::select! {
            r = follow(&config, &verifier, &routing, &advertise, &state_dir, &mut connection) => r,
            _ = stop.changed() => return,
        };
        match result {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(err) => tracing::warn!(error = %err, retry_in = ?backoff, "sync connection lost"),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// How often the activity of wake pools goes to the control plane (ADR-0085).
const ACTIVITY_REPORT: Duration = Duration::from_secs(30);

/// Sends wake requests and the activity of wake pools (ADR-0085) on a connection of its own, so
/// a held request never waits behind a configuration download; reconnects with backoff.
async fn run_wakes(
    config: SyncClientConfig,
    routing: Arc<Routing>,
    mut stop: watch::Receiver<bool>,
) {
    let Some(mut requests) = routing.wakes().take_requests() else {
        return;
    };
    let mut backoff = Duration::from_secs(1);
    loop {
        let result = tokio::select! {
            r = serve_wakes(&config, &routing, &mut requests) => r,
            _ = stop.changed() => return,
        };
        match result {
            Ok(()) => return,
            Err(err) => tracing::debug!(error = %err, retry_in = ?backoff, "wake connection lost"),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn serve_wakes(
    config: &SyncClientConfig,
    routing: &Routing,
    requests: &mut tokio::sync::mpsc::Receiver<String>,
) -> Result<(), SyncError> {
    let mut session = Session::connect(config).await?;
    let mut report = tokio::time::interval(ACTIVITY_REPORT);
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            pool = requests.recv() => {
                let Some(pool) = pool else { return Ok(()) };
                let request = session.request(opngw_proto::sync::WakeRequest { pool: pool.clone() });
                match session.client.wake(request).await {
                    Ok(response) => tracing::info!(
                        pool,
                        state = response.into_inner().state,
                        "cold start requested"
                    ),
                    Err(status) if status.code() == tonic::Code::NotFound => {
                        tracing::warn!(pool, "the control plane knows no sleeping component with this pool");
                    }
                    Err(status) => return Err(SyncError::Transport(chain(&status))),
                }
            }
            _ = report.tick() => {
                let activity = routing.wakes().take_activity();
                if activity.is_empty() {
                    continue;
                }
                let request = session.request(opngw_proto::sync::ActivityReport {
                    pools: activity
                        .iter()
                        .map(|a| opngw_proto::sync::PoolActivity {
                            pool: a.pool.clone(),
                            last_request_ms: a.last_request_ms,
                            in_flight: a.in_flight,
                        })
                        .collect(),
                });
                if let Err(status) = session.client.activity(request).await {
                    routing.wakes().restore(&activity);
                    return Err(SyncError::Transport(chain(&status)));
                }
            }
        }
    }
}

/// Keeps the query stream open (reconnecting with backoff) until `stop` (ADR-0042).
async fn run_queries(
    config: SyncClientConfig,
    routing: Arc<Routing>,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let result = tokio::select! {
            r = answer_queries(&config, &routing) => r,
            _ = stop.changed() => return,
        };
        match result {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(err) => tracing::debug!(error = %err, retry_in = ?backoff, "query stream lost"),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Answers the control plane's questions about the regional logs until the stream ends.
async fn answer_queries(
    config: &SyncClientConfig,
    routing: &Arc<Routing>,
) -> Result<(), SyncError> {
    let mut session = Session::connect(config).await?;
    let (tx, rx) = tokio::sync::mpsc::channel::<opngw_proto::sync::QueryAnswer>(16);
    let request = session.request(tokio_stream::wrappers::ReceiverStream::new(rx));
    let mut queries = session
        .client
        .queries(request)
        .await
        .map_err(|s| SyncError::Transport(chain(&s)))?
        .into_inner();
    while let Some(query) = queries
        .message()
        .await
        .map_err(|s| SyncError::Transport(chain(&s)))?
    {
        let routing = Arc::clone(routing);
        let answer = tokio::task::spawn_blocking(move || answer(&routing, &query))
            .await
            .map_err(|e| SyncError::Transport(e.to_string()))?;
        if tx.send(answer).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// One query: cache purge (edge + gateway), traffic samples / discovery / scripts (gateways), or
/// records/erasure of the regional store.
fn answer(routing: &Routing, query: &opngw_proto::sync::Query) -> opngw_proto::sync::QueryAnswer {
    use crate::regional::Kind;
    let result = (|| {
        if query.kind == "cache_purge" {
            let req: opngw_core::regional::CachePurgeRequest =
                serde_json::from_slice(&query.filter).map_err(|e| e.to_string())?;
            let purged = routing.cache().purge(&query.tenant, &req);
            let ack = opngw_core::regional::CachePurgeAck { purged };
            return Ok::<_, String>(serde_json::to_vec(&ack).unwrap_or_default());
        }
        let filter: opngw_core::regional::QueryFilter =
            serde_json::from_slice(&query.filter).map_err(|e| e.to_string())?;
        if query.kind == "traffic_samples" {
            let samples = routing.sampler().query(&query.tenant, &filter);
            return Ok::<_, String>(serde_json::to_vec(&samples).unwrap_or_default());
        }
        if query.kind == "api_discovery" {
            let endpoints = routing.discovery().query(&query.tenant, &filter);
            return Ok::<_, String>(serde_json::to_vec(&endpoints).unwrap_or_default());
        }
        if query.kind == "script_inventory" {
            let snap = routing.scripts().query(&query.tenant, &filter);
            return Ok::<_, String>(serde_json::to_vec(&snap).unwrap_or_default());
        }
        let logs = routing.regional().ok_or("no regional log store")?;
        let value = if query.kind == "erase_credential" {
            let credential = filter.credential.as_deref().ok_or("credential missing")?;
            serde_json::json!(logs.erase_credential(&query.tenant, credential)?)
        } else {
            let kind = Kind::parse(&query.kind).ok_or("unknown query")?;
            serde_json::Value::Array(logs.query(&query.tenant, kind, &filter)?)
        };
        Ok::<_, String>(serde_json::to_vec(&value).unwrap_or_default())
    })();
    match result {
        Ok(payload) => opngw_proto::sync::QueryAnswer {
            id: query.id,
            payload,
            error: String::new(),
        },
        Err(error) => opngw_proto::sync::QueryAnswer {
            id: query.id,
            payload: Vec::new(),
            error,
        },
    }
}

/// The full snapshot bytes of an update (rebuilt from a delta if needed) and the verified snapshot,
/// or why it is rejected. `Err` only if a delta cannot be applied.
fn open_update(
    update: &mut opngw_proto::sync::ConfigUpdate,
    active: Option<&Active>,
    verifier: &Verifier,
) -> Result<(Vec<u8>, Result<RoutingSnapshot, String>), String> {
    let bytes = match &update.delta {
        None => std::mem::take(&mut update.snapshot),
        Some(delta) => rebuild(active, delta)?,
    };
    let current = active.map_or(0, |a| a.version);
    let result = if update.version <= current {
        Err(format!(
            "version {} is not newer than {current}",
            update.version
        ))
    } else {
        verifier
            .open(&bytes, &update.signature)
            .and_then(|snapshot| {
                if snapshot.version == update.version {
                    Ok(snapshot)
                } else {
                    Err("version in snapshot does not match the update".to_owned())
                }
            })
    };
    Ok((bytes, result))
}

/// How often collected security events are sent to the control plane.
const EVENT_FLUSH: Duration = Duration::from_secs(2);

/// Sends the collected security events; on failure they go back into the buffer.
async fn send_events(session: &mut Session, routing: &Routing) {
    let (events, dropped) = routing.events().take();
    if events.is_empty() && dropped == 0 {
        return;
    }
    let batch = opngw_proto::sync::EventBatch {
        events: events.clone(),
        dropped,
    };
    let request = session.request(batch);
    if let Err(status) = session.client.events(request).await {
        tracing::debug!(error = %chain(&status), "security events not delivered, kept for the next batch");
        routing.events().restore(events, dropped);
    }
}

/// Sends the collected traffic records; on failure they go back into the buffer.
async fn send_traffic(session: &mut Session, routing: &Routing) {
    let (records, dropped) = routing.traffic().take();
    if records.is_empty() && dropped == 0 {
        return;
    }
    let request = session.request(opngw_proto::sync::TrafficBatch {
        records: records.clone(),
        dropped,
    });
    if let Err(status) = session.client.traffic(request).await {
        tracing::debug!(error = %chain(&status), "traffic records not delivered, kept for the next batch");
        routing.traffic().restore(records, dropped);
    }
}

/// Installs listener keys and introspection secrets for the active configuration (fetched
/// if missing), and persists a copy for restarts.
async fn install_and_persist(
    session: &mut Session,
    state_dir: &Path,
    routing: &Routing,
    snapshot: &RoutingSnapshot,
    bytes: &[u8],
    signature: &[u8],
) {
    install_listener_certs(
        Some(&mut *session),
        state_dir,
        routing,
        &snapshot.listener_certificates,
    )
    .await;
    install_introspection_secrets(Some(session), state_dir, routing, snapshot).await;
    if let Err(err) = persist(state_dir, bytes, signature) {
        tracing::warn!(error = %err, "cannot persist configuration");
    }
}

/// Reports quota usage, requests per API version and per application component (ADR-0158); the
/// answer brings the quota totals of all gateways.
async fn send_usage(session: &mut Session, routing: &Routing) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let entries = routing.quotas().report(now);
    let (versions, dropped) = routing.usage().take();
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "requests not counted in the version usage (too many callers)"
        );
    }
    let (tenants, tenants_dropped) = routing.tenant_usage().take();
    if tenants_dropped > 0 {
        tracing::warn!(
            dropped = tenants_dropped,
            "requests not counted in the tenant usage (too many tenants)"
        );
    }
    let turn = routing.turn().take();
    let (apps, apps_dropped) = routing.app_metrics().take();
    if apps_dropped > 0 {
        tracing::warn!(
            dropped = apps_dropped,
            "requests not counted in the application metrics (too many components)"
        );
    }
    if entries.is_empty()
        && versions.is_empty()
        && tenants.is_empty()
        && turn.is_empty()
        && apps.is_empty()
    {
        return;
    }
    let request = session.request(opngw_proto::sync::UsageReport {
        entries: entries.clone(),
        versions: versions.clone(),
        tenants: tenants.clone(),
        turn: turn.clone(),
        apps: apps.clone(),
    });
    match session.client.usage(request).await {
        Ok(totals) => routing.quotas().settle(&totals.into_inner().entries),
        Err(status) => {
            tracing::debug!(error = %chain(&status), "usage not delivered, kept for the next report");
            routing.quotas().unsettle(&entries);
            routing.usage().restore(versions);
            routing.tenant_usage().restore(tenants);
            routing.turn().restore(turn);
            routing.app_metrics().restore(apps);
        }
    }
}

/// State kept across connections.
struct Connection<'a> {
    active: &'a mut Option<Active>,
    client_cert: &'a mut Option<String>,
    node_cert: &'a mut Option<String>,
    /// A delta could not be applied: subscribe for full snapshots once.
    full_next: &'a mut bool,
}

/// One connection: subscribe from the active version and process the stream until it ends.
async fn follow(
    config: &SyncClientConfig,
    verifier: &Verifier,
    routing: &Routing,
    advertise: &Advertise,
    state_dir: &Path,
    state: &mut Connection<'_>,
) -> Result<(), SyncError> {
    let Connection {
        active,
        client_cert,
        node_cert,
        full_next,
    } = state;
    let mut session = Session::connect(config).await?;
    let known_version = active.as_ref().map_or(0, |a| a.version);
    let mut stream = session
        .subscribe(known_version, !**full_next, advertise)
        .await?;
    tracing::info!(known_version, "subscribed to the sync API");
    if let Some(a) = active.as_ref() {
        session.report(a.version, a.sha256.clone(), Ok(())).await;
    }

    let mut renewal = tokio::time::interval(CERT_CHECK);
    let mut flush = tokio::time::interval(EVENT_FLUSH);
    let mut rotation = tokio::time::interval(ROTATE_CHECK);
    let token_path = config.token_path();
    loop {
        let mut update = tokio::select! {
            message = stream.message() => match message.map_err(|s| SyncError::Transport(chain(&s)))? {
                Some(update) => update,
                None => break,
            },
            // First tick fires immediately: request a certificate right after subscribing.
            _ = renewal.tick() => {
                renew(&mut session, state_dir, routing, (client_cert, node_cert)).await;
                continue;
            }
            _ = rotation.tick() => {
                if session.rotate(&token_path).await {
                    tracing::info!("renewing certificates on request");
                    **client_cert = None;
                    **node_cert = None;
                    renew(&mut session, state_dir, routing, (client_cert, node_cert)).await;
                }
                continue;
            }
            _ = flush.tick() => {
                send_events(&mut session, routing).await;
                send_traffic(&mut session, routing).await;
                send_usage(&mut session, routing).await;
                continue;
            }
        };
        let from_delta = update.delta.is_some();
        let (bytes, result) = match open_update(&mut update, active.as_ref(), verifier) {
            Ok(opened) => opened,
            Err(err) => {
                **full_next = true;
                return Err(SyncError::Transport(format!("cannot apply delta: {err}")));
            }
        };
        let sha256 = digest(&SHA256, &bytes).as_ref().to_vec();
        match result {
            Ok(snapshot) => {
                if let Err(err) = routing.apply(&snapshot) {
                    tracing::warn!(version = snapshot.version, error = %err, "configuration rejected");
                    session.report(snapshot.version, sha256, Err(err)).await;
                    continue;
                }
                install_and_persist(
                    &mut session,
                    state_dir,
                    routing,
                    &snapshot,
                    &bytes,
                    &update.signature,
                )
                .await;
                tracing::info!(
                    version = snapshot.version,
                    routes = snapshot.routes.len(),
                    delta = from_delta,
                    "configuration activated"
                );
                **full_next = **full_next && from_delta;
                **active = Some(Active {
                    version: snapshot.version,
                    sha256: sha256.clone(),
                    bytes,
                });
                session.report(snapshot.version, sha256, Ok(())).await;
            }
            Err(err) if from_delta => {
                // Most likely a delta bug, not a bad configuration: fetch the full snapshot.
                **full_next = true;
                return Err(SyncError::Transport(format!(
                    "delta result rejected: {err}"
                )));
            }
            Err(err) => {
                // The previous configuration stays active (NACK).
                tracing::warn!(version = update.version, error = %err, "configuration rejected");
                session.report(update.version, sha256, Err(err)).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn deltas_only_apply_to_the_active_version() {
        use opngw_proto::sync::{Delta, DeltaCopy, DeltaOp, delta_op};
        let active = Active::new(4, b"{\"version\":4}".to_vec());
        let delta = |base, ops: Vec<delta_op::Op>| Delta {
            base_version: base,
            ops: ops.into_iter().map(|op| DeltaOp { op: Some(op) }).collect(),
        };
        let copy = |offset, length| delta_op::Op::Copy(DeltaCopy { offset, length });
        let ok = delta(4, vec![copy(0, 11), delta_op::Op::Insert(b"5}".to_vec())]);
        assert_eq!(rebuild(Some(&active), &ok).unwrap(), b"{\"version\":5}");
        assert!(
            rebuild(Some(&active), &delta(3, vec![copy(0, 1)])).is_err(),
            "other base"
        );
        assert!(rebuild(None, &ok).is_err(), "nothing active");
        assert!(
            rebuild(Some(&active), &delta(4, vec![copy(10, 99)])).is_err(),
            "outside"
        );
        assert!(
            rebuild(
                Some(&active),
                &Delta {
                    base_version: 4,
                    ops: vec![DeltaOp { op: None }]
                }
            )
            .is_err()
        );
    }

    #[test]
    fn verifies_signatures() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let verifier = Verifier::new(&STANDARD.encode(key.public_key().as_ref())).unwrap();
        let bytes = br#"{"version":1,"pools":[],"routes":[]}"#;
        let signature = key.sign(bytes);
        assert_eq!(verifier.open(bytes, signature.as_ref()).unwrap().version, 1);

        let tampered = br#"{"version":2,"pools":[],"routes":[]}"#;
        assert!(verifier.open(tampered, signature.as_ref()).is_err());
        assert!(Verifier::new("c2hvcnQ=").is_err());
    }
}
