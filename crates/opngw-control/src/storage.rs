//! Storage API (M19, ADR-0061): streams storage nodes the buckets with their data keys and the
//! access keys with their secrets. Served next to the sync API on the same listener.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_core::NodeRole;
use opngw_pki::vault::Vault;
use opngw_proto::storage::storage_server::Storage;
use opngw_proto::storage::{
    AccessKey, Bucket, Placement, PlacementReplica, ReplicaReport, ReportReply, StoragePeer,
    StorageState, WatchRequest,
};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::auth::hash_token;
use crate::gateway::Node;
use crate::node_status::Heartbeat;
use crate::storage_placement::PlacementParams;
use crate::store::{
    BucketReportRow, ConfigStore, StoragePeerRow, StorageReport, StorageStore, StoredPlacement,
};

/// Without a change notification the version is still read this often, so a change made by
/// another control-plane instance (or a removed tenant) arrives as well.
const POLL: Duration = Duration::from_secs(30);
/// First wait after the state could not be read; it doubles with every failure in a row.
const RETRY_FIRST: Duration = Duration::from_millis(100);
/// Longest wait between reads of a state that keeps failing.
const RETRY_MAX: Duration = Duration::from_secs(2);
/// Failures in a row before they are logged as warnings: one is usually a busy database.
const RETRY_WARN_AFTER: u32 = 3;

/// Wait before the next read after `failures` failed reads in a row (at least one): doubling
/// from [`RETRY_FIRST`] up to [`RETRY_MAX`], less up to a quarter as jitter so the streams of
/// many nodes do not retry in step.
fn retry_delay(failures: u32) -> Duration {
    let base = RETRY_FIRST
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(RETRY_MAX);
    let mut byte = [0u8; 1];
    let jitter =
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut byte).is_ok() {
            base / 4 * u32::from(byte[0]) / 255
        } else {
            Duration::ZERO
        };
    base - jitter
}

/// Characters of generated access key ids (no look-alikes).
const KEY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Vault context of a bucket's data key.
fn bucket_context(id: Uuid) -> String {
    format!("storage-bucket:{id}")
}

/// Vault context of an access key's secret.
fn key_context(id: &str) -> String {
    format!("storage-key:{id}")
}

fn random(bytes: &mut [u8]) -> Result<(), String> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| "the system random number generator failed".to_owned())
}

/// A new data key for a bucket, sealed for the store.
///
/// # Errors
///
/// The random number generator or the vault failed.
pub fn new_data_key(vault: &Vault, bucket: Uuid) -> Result<Vec<u8>, String> {
    let mut key = [0u8; 32];
    random(&mut key)?;
    vault
        .seal(&bucket_context(bucket), &key)
        .map_err(|e| e.to_string())
}

/// A new access key: its id (`OGW` and 17 characters, like AWS key ids), the secret (40
/// characters) and the secret sealed for the store.
///
/// # Errors
///
/// The random number generator or the vault failed.
pub fn new_access_key(vault: &Vault) -> Result<(String, String, Vec<u8>), String> {
    let mut raw = [0u8; 17];
    random(&mut raw)?;
    let id: String =
        std::iter::once("OGW".to_owned())
            .chain(raw.iter().map(|b| {
                char::from(KEY_ALPHABET[usize::from(*b) % KEY_ALPHABET.len()]).to_string()
            }))
            .collect();
    let mut secret = [0u8; 30];
    random(&mut secret)?;
    let secret = URL_SAFE_NO_PAD.encode(secret);
    let sealed = vault
        .seal(&key_context(&id), secret.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok((id, secret, sealed))
}

/// The secret of an access key from its sealed form.
///
/// # Errors
///
/// The vault cannot open it.
pub fn open_access_key(vault: &Vault, id: &str, sealed: &[u8]) -> Result<String, String> {
    let secret = vault
        .open(&key_context(id), sealed)
        .map_err(|e| e.to_string())?;
    String::from_utf8(secret).map_err(|e| e.to_string())
}

/// Whether `name` is a valid bucket name (the DNS-safe subset of S3's rules).
#[must_use]
pub fn valid_bucket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !name.contains("--")
        && !name.starts_with("opngw-")
}

/// The platform bucket of database backups (ADR-0067); tenant bucket names never begin with
/// `opngw-`.
pub const BACKUP_BUCKET: &str = "opngw-backups";
/// Access key of the backup bucket (database nodes only).
pub const BACKUP_KEY_ID: &str = "OGWBACKUPS0000000000";
/// Id of the backup bucket.
const BACKUP_BUCKET_ID: Uuid = Uuid::from_u128(0x6f70_6e67_7762_6163_6b75_7073_0000_0001);

/// The platform bucket of PostgreSQL backups (ADR-0069), with its own key for runners.
pub const POSTGRES_BACKUP_BUCKET: &str = "opngw-postgres-backups";
/// Access key of the PostgreSQL backup bucket (runners only).
pub const POSTGRES_BACKUP_KEY_ID: &str = "OGWPGBACKUPS00000000";
/// Id of the PostgreSQL backup bucket.
const POSTGRES_BACKUP_BUCKET_ID: Uuid = Uuid::from_u128(0x6f70_6e67_7762_6163_6b75_7073_0000_0002);

/// Which platform backup bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupBucket {
    /// SQLite databases (database nodes).
    Databases,
    /// PostgreSQL instances (runners).
    Postgres,
}

impl BackupBucket {
    /// Bucket name and access key id.
    #[must_use]
    pub const fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Databases => (BACKUP_BUCKET, BACKUP_KEY_ID),
            Self::Postgres => (POSTGRES_BACKUP_BUCKET, POSTGRES_BACKUP_KEY_ID),
        }
    }

    const fn id(self) -> Uuid {
        match self {
            Self::Databases => BACKUP_BUCKET_ID,
            Self::Postgres => POSTGRES_BACKUP_BUCKET_ID,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Databases => "",
            Self::Postgres => "postgres-",
        }
    }
}

/// Data key and secret of a backup bucket, derived from a sealed random seed.
pub struct BackupCredentials {
    pub data_key: Vec<u8>,
    pub secret: String,
}

impl std::fmt::Debug for BackupCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupCredentials").finish_non_exhaustive()
    }
}

/// The backup bucket's credentials; the seed is created on first use.
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn backup_credentials(
    store: &dyn StorageStore,
    vault: &Vault,
    bucket: BackupBucket,
) -> Result<BackupCredentials, String> {
    let key = seed_key(store, vault).await?;
    let derive = |label: &str| {
        let label = format!("{}{label}", bucket.label());
        ring::hmac::sign(&key, label.as_bytes()).as_ref().to_vec()
    };
    let secret: String = URL_SAFE_NO_PAD
        .encode(derive("secret"))
        .chars()
        .take(40)
        .collect();
    Ok(BackupCredentials {
        data_key: derive("data-key"),
        secret,
    })
}

/// The control plane's token for a SQLite database's query API, used by the database editor
/// (ADR-0083); the database nodes receive only its SHA-256.
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn editor_token(
    store: &dyn StorageStore,
    vault: &Vault,
    database: uuid::Uuid,
) -> Result<String, String> {
    let key = seed_key(store, vault).await?;
    Ok(URL_SAFE_NO_PAD
        .encode(ring::hmac::sign(&key, format!("database-editor:{database}").as_bytes()).as_ref()))
}

/// A database's replication token (ADR-0125): read replicas on other database nodes pull with
/// it; the primary's node receives only its SHA-256.
///
/// # Errors
///
/// The store or the vault failed.
pub async fn replication_token(
    store: &dyn StorageStore,
    vault: &Vault,
    database: uuid::Uuid,
) -> Result<String, String> {
    let key = seed_key(store, vault).await?;
    Ok(URL_SAFE_NO_PAD.encode(
        ring::hmac::sign(&key, format!("database-replication:{database}").as_bytes()).as_ref(),
    ))
}

/// The tenant's console key (ADR-0105): the control plane browses the tenant's buckets with it.
/// Storage nodes receive it with every tenant that has buckets; its id begins with `OGWC`.
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn console_credentials(
    store: &dyn StorageStore,
    vault: &Vault,
    tenant: Uuid,
) -> Result<(String, String), String> {
    let key = seed_key(store, vault).await?;
    let derive = |label: String| ring::hmac::sign(&key, label.as_bytes()).as_ref().to_vec();
    let id: String = std::iter::once("OGWC".to_owned())
        .chain(
            derive(format!("console-key-id:{tenant}"))
                .iter()
                .take(16)
                .map(|b| {
                    char::from(KEY_ALPHABET[usize::from(*b) % KEY_ALPHABET.len()]).to_string()
                }),
        )
        .collect();
    let secret: String = URL_SAFE_NO_PAD
        .encode(derive(format!("console-key:{tenant}")))
        .chars()
        .take(40)
        .collect();
    Ok((id, secret))
}

/// Id of a bucket's public read key (ADR-0127): `OGWP` and 16 characters derived from the bucket
/// id. Not secret; gateways find it in the snapshot.
#[must_use]
pub fn public_key_id(bucket: Uuid) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("public-key-id:{bucket}").as_bytes(),
    );
    std::iter::once("OGWP".to_owned())
        .chain(
            digest.as_ref().iter().take(16).map(|b| {
                char::from(KEY_ALPHABET[usize::from(*b) % KEY_ALPHABET.len()]).to_string()
            }),
        )
        .collect()
}

/// Id under which gateways fetch a public bucket's read key: the bucket id as 32 hex digits.
#[must_use]
pub fn public_secret_id(bucket: Uuid) -> String {
    bucket.simple().to_string()
}

/// The secret of a bucket's public read key (ADR-0127), derived from the installation's seed.
/// Storage nodes receive it while the bucket is public; gateways fetch it by
/// [`public_secret_id`].
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn public_secret(
    store: &dyn StorageStore,
    vault: &Vault,
    bucket: Uuid,
) -> Result<String, String> {
    let key = seed_key(store, vault).await?;
    Ok(URL_SAFE_NO_PAD
        .encode(ring::hmac::sign(&key, format!("public-key:{bucket}").as_bytes()).as_ref())
        .chars()
        .take(40)
        .collect())
}

/// Id of a bucket's signing key (ADR-0127 addendum): `OGWS` and 16 characters derived from the
/// bucket id and the key's generation, so a new generation is a new key.
#[must_use]
pub fn signing_key_id(bucket: Uuid, generation: u32) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("signing-key-id:{bucket}:{generation}").as_bytes(),
    );
    std::iter::once("OGWS".to_owned())
        .chain(
            digest.as_ref().iter().take(16).map(|b| {
                char::from(KEY_ALPHABET[usize::from(*b) % KEY_ALPHABET.len()]).to_string()
            }),
        )
        .collect()
}

/// The secret of a bucket's signing key (ADR-0127 addendum), derived from the installation's
/// seed. Only the control plane signs with it; storage nodes receive it to check signed URLs.
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn signing_secret(
    store: &dyn StorageStore,
    vault: &Vault,
    bucket: Uuid,
    generation: u32,
) -> Result<String, String> {
    let key = seed_key(store, vault).await?;
    Ok(signing_secret_from(&key, bucket, generation))
}

fn signing_secret_from(seed: &ring::hmac::Key, bucket: Uuid, generation: u32) -> String {
    URL_SAFE_NO_PAD
        .encode(
            ring::hmac::sign(
                seed,
                format!("signing-key:{bucket}:{generation}").as_bytes(),
            )
            .as_ref(),
        )
        .chars()
        .take(40)
        .collect()
}

/// The installation's secrets derive from one sealed random seed, created on first use.
/// A bucket's chunk id key (ADR-0161 §2): derived from the installation's sealed storage seed
/// and the bucket id, never from the bucket's data key, so it stays the same if that key is ever
/// rotated.
fn chunk_key(seed: &ring::hmac::Key, bucket: Uuid) -> Vec<u8> {
    ring::hmac::sign(seed, format!("chunk-key:{bucket}").as_bytes())
        .as_ref()
        .to_vec()
}

/// Whether a bucket writes content-addressed chunks (ADR-0161 §4): every node of its replica set
/// reports the capability. Unplaced buckets keep blobs, since their nodes are unknown.
fn writes_chunks(placement: Option<&StoredPlacement>, peers: &[StoragePeerRow]) -> bool {
    placement.is_some_and(|p| {
        !p.replicas.is_empty()
            && p.replicas.iter().all(|r| {
                peers.iter().any(|peer| {
                    peer.node_id == r.node_id && peer.capabilities.iter().any(|c| c == "chunks")
                })
            })
    })
}

async fn seed_key(store: &dyn StorageStore, vault: &Vault) -> Result<ring::hmac::Key, String> {
    const CONTEXT: &str = "storage-backup";
    let stored = store.backup_seed().await.map_err(|e| e.to_string())?;
    let sealed = if let Some(sealed) = stored {
        sealed
    } else {
        let mut seed = [0u8; 32];
        random(&mut seed)?;
        let sealed = vault.seal(CONTEXT, &seed).map_err(|e| e.to_string())?;
        store
            .init_backup_seed(&sealed)
            .await
            .map_err(|e| e.to_string())?;
        // Another instance may have stored its seed first; use whatever is stored.
        store
            .backup_seed()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("the backup seed was not stored")?
    };
    let seed = vault.open(CONTEXT, &sealed).map_err(|e| e.to_string())?;
    Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed))
}

/// The platform buckets by name and id (they get placements like tenant buckets, ADR-0139).
#[must_use]
pub fn platform_buckets() -> Vec<(String, Uuid)> {
    [BackupBucket::Databases, BackupBucket::Postgres]
        .into_iter()
        .map(|kind| (kind.names().0.to_owned(), kind.id()))
        .collect()
}

/// The secret that signs calls between storage nodes (ADR-0139), derived from the seed.
///
/// # Errors
///
/// The store, the random number generator or the vault failed.
pub async fn replication_secret(
    store: &dyn StorageStore,
    vault: &Vault,
) -> Result<Vec<u8>, String> {
    let key = seed_key(store, vault).await?;
    Ok(ring::hmac::sign(&key, b"storage-replication")
        .as_ref()
        .to_vec())
}

/// Wakes the connected storage nodes when buckets or keys change, and holds the replication
/// defaults (`[storage]`, ADR-0139).
#[derive(Debug)]
pub struct StorageHub {
    changed: watch::Sender<u64>,
    params: PlacementParams,
}

impl Default for StorageHub {
    fn default() -> Self {
        Self::new(PlacementParams::default())
    }
}

impl StorageHub {
    /// A hub with these replication defaults.
    #[must_use]
    pub fn new(params: PlacementParams) -> Self {
        Self {
            changed: watch::channel(0).0,
            params,
        }
    }

    /// The replication defaults.
    #[must_use]
    pub const fn params(&self) -> PlacementParams {
        self.params
    }

    /// Changes so far and a receiver that wakes on the next one (ADR-0153: other instances are
    /// told about local changes).
    #[must_use]
    pub fn watch_changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Tells every connected storage node to check the version.
    pub fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// gRPC service for storage nodes.
#[derive(Debug, Clone)]
pub struct StorageService {
    nodes: Arc<dyn ConfigStore>,
    store: Arc<dyn StorageStore>,
    hub: Arc<StorageHub>,
    vault: Option<Arc<Vault>>,
    quota: Option<u64>,
}

impl StorageService {
    /// Limits every tenant to `quota` bytes (`[hosting] storage_quota_bytes`).
    #[must_use]
    pub const fn with_quota(mut self, quota: Option<u64>) -> Self {
        self.quota = quota;
        self
    }

    /// Creates the service; without the vault no state can be handed out.
    #[must_use]
    pub fn new(
        nodes: Arc<dyn ConfigStore>,
        store: Arc<dyn StorageStore>,
        hub: Arc<StorageHub>,
        vault: Option<Arc<Vault>>,
    ) -> Self {
        Self {
            nodes,
            store,
            hub,
            vault,
            quota: None,
        }
    }

    /// The approved storage node behind the node token.
    async fn authenticate<T>(&self, request: &Request<T>) -> Result<Node, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("node token required"))?;
        match self.nodes.node_by_token(&hash_token(token)).await {
            Ok(Some(node)) if !node.approved => Err(Status::failed_precondition(
                "the node waits for approval in the console",
            )),
            Ok(Some(node)) if node.role != NodeRole::Storage => Err(Status::permission_denied(
                "only storage nodes receive buckets and access keys",
            )),
            Ok(Some(node)) => Ok(node),
            Ok(None) => Err(Status::unauthenticated("unknown node token")),
            Err(err) => {
                tracing::error!(error = %err, "node lookup failed");
                Err(Status::internal("internal error"))
            }
        }
    }
}

/// The state with data keys and secrets opened. A key restricted to buckets of which none is
/// left reaches nothing and is left out (an empty list would mean every bucket on the node).
///
/// # Errors
///
/// The store failed or a sealed value could not be opened.
#[allow(clippy::too_many_lines)]
pub async fn opened(
    store: &dyn StorageStore,
    vault: &Vault,
    quota: Option<u64>,
) -> Result<StorageState, Status> {
    let state = store.storage_state().await.map_err(|err| {
        tracing::error!(error = %err, "cannot read the storage state");
        Status::internal("internal error")
    })?;
    let sealed = |err: opngw_pki::PkiError| {
        tracing::error!(error = %err, "cannot open a sealed storage secret");
        Status::internal("internal error")
    };
    let placement = |id: Uuid| {
        state.placements.get(&id).map(|p| Placement {
            epoch: u64::try_from(p.epoch).unwrap_or(0),
            replicas: p
                .replicas
                .iter()
                .map(|r| PlacementReplica {
                    node_id: r.node_id.to_string(),
                    ready: r.ready,
                })
                .collect(),
        })
    };
    let seed = seed_key(store, vault).await.map_err(|error| {
        tracing::error!(error, "cannot open the storage seed");
        Status::internal("internal error")
    })?;
    let chunks = |id: Uuid| writes_chunks(state.placements.get(&id), &state.peers);
    let buckets = state
        .buckets
        .into_iter()
        .map(|b| {
            Ok(Bucket {
                data_key: vault
                    .open(&bucket_context(b.id), &b.sealed_key)
                    .map_err(sealed)?,
                placement: placement(b.id),
                chunk_key: chunk_key(&seed, b.id),
                chunks: chunks(b.id),
                id: b.id.to_string(),
                name: b.name,
                tenant: b.tenant_id.to_string(),
            })
        })
        .collect::<Result<_, Status>>()?;
    let keys = state
        .keys
        .into_iter()
        .filter(|k| k.all_buckets || !k.buckets.is_empty())
        .map(|k| {
            let secret = vault
                .open(&key_context(&k.id), &k.sealed_secret)
                .map_err(sealed)?;
            Ok(AccessKey {
                secret: String::from_utf8(secret)
                    .map_err(|_| Status::internal("internal error"))?,
                id: k.id,
                tenant: k.tenant_id.to_string(),
                buckets: k.buckets,
                all_buckets: k.all_buckets,
                write: k.write,
            })
        })
        .collect::<Result<_, Status>>()?;
    let (mut buckets, mut keys): (Vec<Bucket>, Vec<AccessKey>) = (buckets, keys);
    keys.extend(console_keys(store, vault, &buckets).await?);
    // Read-only keys of the public buckets (ADR-0127), for the gateways that serve them.
    for id in &state.public {
        let Some(bucket) = buckets.iter().find(|b| b.id == id.to_string()) else {
            continue;
        };
        let secret = public_secret(store, vault, *id).await.map_err(|error| {
            tracing::error!(error, "cannot derive a public read key");
            Status::internal("internal error")
        })?;
        keys.push(AccessKey {
            id: public_key_id(*id),
            secret,
            tenant: bucket.tenant.clone(),
            buckets: vec![bucket.name.clone()],
            all_buckets: false,
            write: false,
        });
    }
    keys.extend(signing_keys(store, vault, &state.signing, &buckets).await?);
    for kind in [BackupBucket::Databases, BackupBucket::Postgres] {
        let backup = backup_credentials(store, vault, kind)
            .await
            .map_err(|error| {
                tracing::error!(error, "cannot derive the backup credentials");
                Status::internal("internal error")
            })?;
        let (bucket, key) = kind.names();
        buckets.push(Bucket {
            id: kind.id().to_string(),
            name: bucket.to_owned(),
            tenant: Uuid::nil().to_string(),
            data_key: backup.data_key,
            placement: placement(kind.id()),
            chunk_key: chunk_key(&seed, kind.id()),
            chunks: chunks(kind.id()),
        });
        keys.push(AccessKey {
            id: key.to_owned(),
            secret: backup.secret,
            tenant: Uuid::nil().to_string(),
            buckets: vec![bucket.to_owned()],
            all_buckets: false,
            write: true,
        });
    }
    // The same limit for every tenant with buckets; the platform's backup buckets have none.
    let quotas = quota.map_or_else(Default::default, |bytes| {
        buckets
            .iter()
            .filter(|b| b.tenant != Uuid::nil().to_string())
            .map(|b| (b.tenant.clone(), bytes))
            .collect()
    });
    // This node's id and the replication secret are added per stream.
    let peers = state
        .peers
        .iter()
        .map(|p| StoragePeer {
            id: p.node_id.to_string(),
            s3_url: p.s3_url.clone(),
            replication_url: p.replication_url.clone(),
        })
        .collect();
    Ok(StorageState {
        version: state.version,
        buckets,
        keys,
        quotas,
        node_id: String::new(),
        peers,
        replication_secret: Vec::new(),
    })
}

/// Signing keys of the buckets whose policy allows signed URLs (ADR-0127 addendum), derived from
/// the seed opened once.
async fn signing_keys(
    store: &dyn StorageStore,
    vault: &Vault,
    signing: &[(Uuid, u32)],
    buckets: &[Bucket],
) -> Result<Vec<AccessKey>, Status> {
    if signing.is_empty() {
        return Ok(Vec::new());
    }
    let seed = seed_key(store, vault).await.map_err(|error| {
        tracing::error!(error, "cannot open the seed of the signing keys");
        Status::internal("internal error")
    })?;
    let by_id: std::collections::HashMap<&str, &Bucket> =
        buckets.iter().map(|b| (b.id.as_str(), b)).collect();
    Ok(signing
        .iter()
        .filter_map(|(id, generation)| {
            let bucket = by_id.get(id.to_string().as_str())?;
            Some(AccessKey {
                id: signing_key_id(*id, *generation),
                secret: signing_secret_from(&seed, *id, *generation),
                tenant: bucket.tenant.clone(),
                buckets: vec![bucket.name.clone()],
                all_buckets: false,
                write: true,
            })
        })
        .collect())
}

/// The console key of every tenant with buckets (ADR-0105).
async fn console_keys(
    store: &dyn StorageStore,
    vault: &Vault,
    buckets: &[Bucket],
) -> Result<Vec<AccessKey>, Status> {
    let tenants: std::collections::BTreeSet<&str> =
        buckets.iter().map(|b| b.tenant.as_str()).collect();
    let mut keys = Vec::new();
    for tenant in tenants {
        let Ok(id) = Uuid::parse_str(tenant) else {
            continue;
        };
        let (key, secret) = console_credentials(store, vault, id)
            .await
            .map_err(|error| {
                tracing::error!(error, "cannot derive a console key");
                Status::internal("internal error")
            })?;
        keys.push(AccessKey {
            id: key,
            secret,
            tenant: tenant.to_owned(),
            buckets: Vec::new(),
            all_buckets: true,
            write: true,
        });
    }
    Ok(keys)
}

#[tonic::async_trait]
impl Storage for StorageService {
    type WatchStream = ReceiverStream<Result<StorageState, Status>>;

    async fn watch(
        &self,
        request: Request<WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let node = self.authenticate(&request).await?;
        let vault = self
            .vault
            .clone()
            .ok_or_else(|| Status::failed_precondition("the vault is not configured"))?;
        let request = request.into_inner();
        let _ = self
            .nodes
            .node_seen(node.id, &request.software_version)
            .await;
        tracing::info!(node = %node.name, known_version = request.known_version, "storage node watching");
        let nodes = Arc::clone(&self.nodes);
        let store = Arc::clone(&self.store);
        let quota = self.quota;
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            // Every new stream starts with the state: settings that are not versioned (quotas)
            // may have changed while the node was away.
            let mut sent: Option<u64> = None;
            // Failed reads of the storage version in a row: a transient error (a busy
            // database) is retried soon instead of leaving the node without its state until
            // the next change or poll.
            let mut failures: u32 = 0;
            let mut heartbeat = Heartbeat::new(node.id);
            loop {
                heartbeat.beat(nodes.as_ref()).await;
                // A removed node stops receiving secrets on its open stream.
                match nodes.node(node.id).await {
                    Ok(Some(current)) if current.approved => {}
                    Ok(_) => {
                        let _ = tx.send(Err(Status::unauthenticated("node removed"))).await;
                        return;
                    }
                    Err(err) => tracing::warn!(error = %err, "node lookup failed"),
                }
                let version = store.storage_version().await;
                if version.is_ok() {
                    failures = 0;
                }
                match version {
                    Ok(version) if sent.is_none_or(|sent| version > sent) => {
                        let state = match opened(store.as_ref(), &vault, quota).await {
                            Ok(mut state) => match replication_secret(store.as_ref(), &vault).await
                            {
                                Ok(secret) => {
                                    state.node_id = node.id.to_string();
                                    state.replication_secret = secret;
                                    Ok(state)
                                }
                                Err(error) => {
                                    tracing::error!(error, "cannot derive the replication secret");
                                    Err(Status::internal("internal error"))
                                }
                            },
                            Err(status) => Err(status),
                        };
                        match state {
                            Ok(state) => {
                                let version = state.version;
                                if tx.send(Ok(state)).await.is_err() {
                                    return;
                                }
                                sent = Some(version);
                                if let Err(err) = nodes.node_synced(node.id, version).await {
                                    tracing::warn!(error = %err, "cannot record the delivered storage state");
                                }
                            }
                            Err(status) => {
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        failures = failures.saturating_add(1);
                        if failures >= RETRY_WARN_AFTER {
                            tracing::warn!(error = %err, failures, "cannot read the storage version");
                        } else {
                            tracing::debug!(error = %err, failures, "cannot read the storage version; retrying");
                        }
                    }
                }
                let wait = if failures > 0 {
                    retry_delay(failures)
                } else {
                    POLL
                };
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(wait) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn report(
        &self,
        request: Request<ReplicaReport>,
    ) -> Result<Response<ReportReply>, Status> {
        let node = self.authenticate(&request).await?;
        let report = request.into_inner();
        let valid_url = |url: &str| {
            url.len() <= 200 && (url.starts_with("http://") || url.starts_with("https://"))
        };
        if !valid_url(&report.s3_url) || !valid_url(&report.replication_url) {
            return Err(Status::invalid_argument(
                "s3_url and replication_url must be http(s) URLs",
            ));
        }
        let _ = self
            .nodes
            .node_seen(node.id, &report.software_version)
            .await;
        let row = StorageReport {
            s3_url: report.s3_url,
            replication_url: report.replication_url,
            buckets: report
                .buckets
                .into_iter()
                .take(100_000)
                .map(|b| BucketReportRow {
                    bucket: b.bucket,
                    epoch: i64::try_from(b.epoch).unwrap_or(i64::MAX),
                    primary: b.primary,
                    active: b.active,
                    replicas: b
                        .replicas
                        .into_iter()
                        .filter_map(|r| Some((Uuid::parse_str(&r.node_id).ok()?, r.in_sync)))
                        .collect(),
                    stored_bytes: i64::try_from(b.stored_bytes).unwrap_or(i64::MAX),
                    scrub_repaired: i64::try_from(b.scrub_repaired).unwrap_or(i64::MAX),
                    scrub_failed: i64::try_from(b.scrub_failed).unwrap_or(i64::MAX),
                })
                .collect(),
            capabilities: report
                .capabilities
                .into_iter()
                .filter(|c| c.len() <= 32)
                .take(16)
                .collect(),
        };
        let changed = self
            .store
            .storage_report(node.id, &row, &platform_buckets(), crate::clock::now())
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot record a storage report");
                Status::internal("internal error")
            })?;
        if changed {
            self.hub.notify();
        }
        Ok(Response::new(ReportReply {}))
    }
}

/// Keeps the buckets' replica sets in line with the storage nodes (ADR-0139): placement of new
/// buckets, failover, replacement. The holder of the jobs lease runs it (ADR-0151); the store
/// serializes the changes.
pub async fn run_placement(
    store: Arc<dyn StorageStore>,
    hub: Arc<StorageHub>,
    mut stop: watch::Receiver<bool>,
) {
    let platform: Vec<Uuid> = platform_buckets().into_iter().map(|(_, id)| id).collect();
    loop {
        match store
            .reconcile_storage_placements(hub.params(), &platform, crate::clock::now())
            .await
        {
            Ok(true) => hub.notify(),
            Ok(false) => {}
            Err(err) => tracing::warn!(error = %err, "storage placement failed"),
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_reads_retry_soon_and_back_off() {
        // Jitter takes off at most a quarter.
        let within = |failures, full: Duration| {
            let delay = retry_delay(failures);
            assert!(
                delay <= full && delay >= full * 3 / 4,
                "{failures}: {delay:?}"
            );
        };
        within(1, Duration::from_millis(100));
        within(2, Duration::from_millis(200));
        within(5, Duration::from_millis(1600));
        within(6, RETRY_MAX);
        within(u32::MAX, RETRY_MAX);
    }

    #[test]
    fn access_keys_and_data_keys() {
        let dir = std::env::temp_dir().join(format!("opngw-storage-vault-{}", Uuid::new_v4()));
        let vault = Vault::load_or_create(&dir.join("master.key")).unwrap();
        let (id, secret, sealed) = new_access_key(&vault).unwrap();
        assert_eq!(id.len(), 20);
        assert!(id.starts_with("OGW") && id.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(secret.len(), 40);
        assert_eq!(
            vault.open(&key_context(&id), &sealed).unwrap(),
            secret.as_bytes()
        );
        assert!(vault.open(&key_context("OGWOTHER"), &sealed).is_err());
        let bucket = Uuid::new_v4();
        let sealed = new_data_key(&vault, bucket).unwrap();
        assert_eq!(
            vault.open(&bucket_context(bucket), &sealed).unwrap().len(),
            32
        );
        assert!(
            vault
                .open(&bucket_context(Uuid::new_v4()), &sealed)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bucket_names() {
        for good in ["abc", "my-bucket-1", "0ab", &"a".repeat(63)] {
            assert!(valid_bucket_name(good), "{good}");
        }
        for bad in [
            "ab",
            "-abc",
            "abc-",
            "ABC",
            "a.b.c",
            "a--b",
            "a_b",
            "opngw-backups",
            &"a".repeat(64),
        ] {
            assert!(!valid_bucket_name(bad), "{bad}");
        }
    }
}
