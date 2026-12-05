//! Database API (M19, ADR-0065): streams database nodes the databases with the hashes of their
//! tokens. Served next to the sync API on the same listener.

use std::sync::Arc;
use std::time::Duration;

use opngw_core::NodeRole;
use opngw_proto::database::database_server::Database;
use opngw_proto::database::{DatabaseState, HostedDatabase, WatchRequest};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::auth::hash_token;
use crate::gateway::Node;
use crate::node_status::Heartbeat;
use crate::store::{ConfigStore, DatabaseNode, DatabaseStore};

/// Without a change notification the version is still read this often, so a change made by
/// another control-plane instance (or a removed tenant) arrives as well.
const POLL: Duration = Duration::from_secs(30);
/// Size limit of a database unless chosen otherwise.
pub const DEFAULT_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest size limit a tenant may choose.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// The agent release whose database nodes receive only the databases they keep and run read
/// replicas (ADR-0125); older nodes receive every database as before.
pub const REPLICA_DATABASE_NODE: &str = "0.1.6";

/// Wakes the connected database nodes when databases or tokens change.
#[derive(Debug)]
pub struct DatabaseHub {
    changed: watch::Sender<u64>,
}

impl Default for DatabaseHub {
    fn default() -> Self {
        Self {
            changed: watch::channel(0).0,
        }
    }
}

impl DatabaseHub {
    /// Tells every connected database node to check the version.
    pub fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// Where database nodes ship backups: the S3 endpoint, the store of the backup seed and the
/// vault that opens it.
#[derive(Debug, Clone)]
pub struct BackupTarget {
    pub endpoint: String,
    pub storage: Arc<dyn crate::store::StorageStore>,
    pub vault: Arc<opngw_pki::vault::Vault>,
}

/// gRPC service for database nodes.
#[derive(Debug, Clone)]
pub struct DatabaseService {
    nodes: Arc<dyn ConfigStore>,
    store: Arc<dyn DatabaseStore>,
    hub: Arc<DatabaseHub>,
    backup: Option<BackupTarget>,
    /// Where the editor's tokens derive from (ADR-0083): every database also accepts the control
    /// plane's own token.
    editor: Option<Editor>,
    /// Where the replication tokens derive from (ADR-0125); without it there are no replicas.
    replication: Option<Editor>,
}

/// The store of the installation's seed and the vault that opens it.
#[derive(Debug, Clone)]
pub struct Editor {
    pub storage: Arc<dyn crate::store::StorageStore>,
    pub vault: Arc<opngw_pki::vault::Vault>,
}

impl DatabaseService {
    /// Creates the service.
    #[must_use]
    pub fn new(
        nodes: Arc<dyn ConfigStore>,
        store: Arc<dyn DatabaseStore>,
        hub: Arc<DatabaseHub>,
    ) -> Self {
        Self {
            nodes,
            store,
            hub,
            backup: None,
            editor: None,
            replication: None,
        }
    }

    /// Lets database nodes run read replicas (ADR-0125): replication tokens derive from the
    /// installation's seed.
    #[must_use]
    pub fn with_replication(mut self, replication: Option<Editor>) -> Self {
        self.replication = replication;
        self
    }

    /// Lets the database editor query every database (ADR-0083).
    #[must_use]
    pub fn with_editor(mut self, editor: Option<Editor>) -> Self {
        self.editor = editor;
        self
    }

    /// Hands database nodes the backup bucket (ADR-0067).
    #[must_use]
    pub fn with_backup(mut self, backup: Option<BackupTarget>) -> Self {
        self.backup = backup;
        self
    }

    /// The approved database node behind the node token.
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
            Ok(Some(node)) if node.role != NodeRole::Database => Err(Status::permission_denied(
                "only database nodes receive databases",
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

/// Where a node stands for a database (ADR-0125).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Placement {
    Primary,
    Replica { primary_url: String },
    Elsewhere,
}

/// Until regions (M29) the oldest approved database node keeps every database; with `auto` the
/// others run replicas when the primary's node has a URL.
fn placement(nodes: &[DatabaseNode], node: Uuid, mode: &str) -> Placement {
    let Some(primary) = nodes.first() else {
        return Placement::Primary;
    };
    // A node missing from the list (approved a moment ago) keeps what it has.
    if primary.id == node || !nodes.iter().any(|n| n.id == node) {
        return Placement::Primary;
    }
    match (&primary.url, mode) {
        (Some(url), "auto") => Placement::Replica {
            primary_url: url.clone(),
        },
        _ => Placement::Elsewhere,
    }
}

/// A database's replication token (ADR-0125), derived like the editor's.
async fn replication_token(editor: &Editor, database: Uuid) -> Result<String, Status> {
    crate::storage::replication_token(editor.storage.as_ref(), &editor.vault, database)
        .await
        .map_err(|error| {
            tracing::error!(error, "cannot derive a replication token");
            Status::internal("internal error")
        })
}

async fn state(
    store: &dyn DatabaseStore,
    target: Option<&BackupTarget>,
    editor: Option<&Editor>,
    replication: Option<&Editor>,
    node: &Node,
) -> Result<DatabaseState, Status> {
    let backup = match target {
        Some(target) => {
            let credentials = crate::storage::backup_credentials(
                target.storage.as_ref(),
                &target.vault,
                crate::storage::BackupBucket::Databases,
            )
            .await
            .map_err(|error| {
                tracing::error!(error, "cannot derive the backup credentials");
                Status::internal("internal error")
            })?;
            Some(opngw_proto::database::Backup {
                endpoint: target.endpoint.clone(),
                bucket: crate::storage::BACKUP_BUCKET.to_owned(),
                region: "auto".to_owned(),
                access_key_id: crate::storage::BACKUP_KEY_ID.to_owned(),
                secret_access_key: credentials.secret,
            })
        }
        None => None,
    };
    let mut state = store.database_state().await.map_err(|err| {
        tracing::error!(error = %err, "cannot read the database state");
        Status::internal("internal error")
    })?;
    if let Some(editor) = editor {
        for (database, hashes) in &mut state.databases {
            let token =
                crate::storage::editor_token(editor.storage.as_ref(), &editor.vault, database.id)
                    .await
                    .map_err(|error| {
                        tracing::error!(error, "cannot derive the editor's token");
                        Status::internal("internal error")
                    })?;
            hashes.push(crate::auth::hash_token(&token));
        }
    }
    // Older nodes keep every database as a primary, as before ADR-0125.
    let current =
        crate::hosting::version_at_least(node.software_version.as_deref(), REPLICA_DATABASE_NODE);
    let mut databases = Vec::new();
    let mut elsewhere = Vec::new();
    for (d, token_hashes) in state.databases {
        let place = if current {
            placement(&state.nodes, node.id, &d.read_replication)
        } else {
            Placement::Primary
        };
        let (primary_url, replication_token, replication_token_hash) = match (&place, replication) {
            (Placement::Elsewhere, _) | (Placement::Replica { .. }, None) => {
                elsewhere.push(d.id.to_string());
                continue;
            }
            (Placement::Replica { primary_url }, Some(replication)) => (
                primary_url.clone(),
                replication_token(replication, d.id).await?,
                Vec::new(),
            ),
            (Placement::Primary, Some(replication)) if current => (
                String::new(),
                String::new(),
                crate::auth::hash_token(&replication_token(replication, d.id).await?),
            ),
            (Placement::Primary, _) => (String::new(), String::new(), Vec::new()),
        };
        databases.push(HostedDatabase {
            id: d.id.to_string(),
            tenant: d.tenant_id.to_string(),
            max_bytes: d.max_bytes,
            token_hashes,
            restore_id: d.restore.map_or_else(String::new, |(id, _)| id.to_string()),
            restore_at_ms: d.restore.map_or(0, |(_, at)| {
                u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
            }),
            branch_of: state
                .branches
                .get(&d.id)
                .map_or_else(String::new, ToString::to_string),
            primary_url,
            replication_token,
            replication_token_hash,
        });
    }
    Ok(DatabaseState {
        version: state.version,
        backup,
        databases,
        elsewhere,
    })
}

/// The URL a node reports for replication, if it is one.
fn replication_url(raw: &str) -> Option<&str> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    (!rest.is_empty()
        && url.len() <= 300
        && !rest.contains(['/', '?', '#', '@', ' '])
        && url.parse::<tonic::codegen::http::Uri>().is_ok())
    .then_some(url)
}

#[tonic::async_trait]
impl Database for DatabaseService {
    type WatchStream = ReceiverStream<Result<DatabaseState, Status>>;

    async fn watch(
        &self,
        request: Request<WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let node = self.authenticate(&request).await?;
        let request = request.into_inner();
        let _ = self
            .nodes
            .node_seen(node.id, &request.software_version)
            .await;
        tracing::info!(node = %node.name, known_version = request.known_version, "database node watching");
        let url = replication_url(&request.replication_url);
        if url.is_none() && !request.replication_url.is_empty() {
            tracing::warn!(node = %node.name, url = request.replication_url, "ignoring an invalid replication URL");
        }
        match self.store.set_database_node_url(node.id, url).await {
            Ok(true) => self.hub.notify(),
            Ok(false) => {}
            Err(err) => tracing::warn!(error = %err, "cannot record the replication URL"),
        }
        let nodes = Arc::clone(&self.nodes);
        let store = Arc::clone(&self.store);
        let backup = self.backup.clone();
        let editor = self.editor.clone();
        let replication = self.replication.clone();
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            // A node that knows nothing gets the state even at version 0.
            let mut sent = (request.known_version > 0).then_some(request.known_version);
            if let Some(known) = sent {
                // What the node already holds counts as delivered.
                let _ = nodes.node_synced(node.id, known).await;
            }
            let mut heartbeat = Heartbeat::new(node.id);
            loop {
                heartbeat.beat(nodes.as_ref()).await;
                // A removed node stops receiving databases on its open stream.
                let mut node = node.clone();
                match nodes.node(node.id).await {
                    Ok(Some(current)) if current.approved => node = current,
                    Ok(_) => {
                        let _ = tx.send(Err(Status::unauthenticated("node removed"))).await;
                        return;
                    }
                    Err(err) => tracing::warn!(error = %err, "node lookup failed"),
                }
                match store.database_version().await {
                    Ok(version) if sent.is_none_or(|sent| version > sent) => {
                        match state(
                            store.as_ref(),
                            backup.as_ref(),
                            editor.as_ref(),
                            replication.as_ref(),
                            &node,
                        )
                        .await
                        {
                            Ok(state) => {
                                let version = state.version;
                                if tx.send(Ok(state)).await.is_err() {
                                    return;
                                }
                                sent = Some(version);
                                if let Err(err) = nodes.node_synced(node.id, version).await {
                                    tracing::warn!(error = %err, "cannot record the delivered database state");
                                }
                            }
                            Err(status) => {
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!(error = %err, "cannot read the database version"),
                }
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(POLL) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u128, url: Option<&str>) -> DatabaseNode {
        DatabaseNode {
            id: Uuid::from_u128(id),
            software_version: Some("0.1.6".into()),
            url: url.map(str::to_owned),
        }
    }

    #[test]
    fn the_oldest_node_keeps_the_primary_and_the_others_replicas() {
        let nodes = [
            node(1, Some("http://db1:9100")),
            node(2, None),
            node(3, None),
        ];
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        assert_eq!(placement(&nodes, first, "auto"), Placement::Primary);
        assert_eq!(placement(&nodes, first, "disabled"), Placement::Primary);
        assert_eq!(
            placement(&nodes, second, "auto"),
            Placement::Replica {
                primary_url: "http://db1:9100".into()
            }
        );
        assert_eq!(placement(&nodes, second, "disabled"), Placement::Elsewhere);
        // Without the primary's URL there is nothing to pull from.
        let unreachable = [node(1, None), node(2, Some("http://db2:9100"))];
        assert_eq!(
            placement(&unreachable, second, "auto"),
            Placement::Elsewhere
        );
        // A node not in the list yet keeps what it has; so does the only node.
        assert_eq!(
            placement(&nodes, Uuid::from_u128(9), "auto"),
            Placement::Primary
        );
        assert_eq!(placement(&[], first, "auto"), Placement::Primary);
    }

    #[test]
    fn replication_urls_are_bare_http_origins() {
        assert_eq!(
            replication_url(" http://database:9100 "),
            Some("http://database:9100")
        );
        assert_eq!(
            replication_url("https://db.internal"),
            Some("https://db.internal")
        );
        for bad in [
            "",
            "database:9100",
            "http://",
            "http://db/path",
            "http://user@db",
            "ftp://db",
        ] {
            assert_eq!(replication_url(bad), None, "{bad}");
        }
    }
}
