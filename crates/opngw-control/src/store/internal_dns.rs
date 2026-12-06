//! What the internal DNS zone is built from (ADR-0118): nodes' internal addresses and the names
//! of the applications runners run.

use std::collections::HashMap;
use std::net::IpAddr;

use async_trait::async_trait;
use uuid::Uuid;

use super::{SqliteStore, StoreResult};

/// A node as the internal zone sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneNode {
    pub name: String,
    /// The peer address of the node's last authenticated runner connection.
    pub internal_address: Option<IpAddr>,
    /// The edge listener `host:port` of a gateway.
    pub edge_endpoint: Option<String>,
}

#[async_trait]
pub trait InternalDnsStore: Send + Sync {
    /// Records the address a node connected from (ADR-0118).
    async fn record_node_address(&self, node: Uuid, address: IpAddr) -> StoreResult<()>;
    /// Approved nodes by name.
    async fn zone_nodes(&self) -> StoreResult<Vec<ZoneNode>>;
    /// Application names by application id, for the ids given (unknown ids are left out).
    async fn application_names(&self, ids: &[String]) -> StoreResult<HashMap<String, String>>;
}

#[async_trait]
impl InternalDnsStore for SqliteStore {
    async fn record_node_address(&self, node: Uuid, address: IpAddr) -> StoreResult<()> {
        sqlx::query(
            "UPDATE nodes SET internal_address = ? WHERE id = ? \
             AND internal_address IS DISTINCT FROM ?",
        )
        .bind(address.to_string())
        .bind(node.to_string())
        .bind(address.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn zone_nodes(&self) -> StoreResult<Vec<ZoneNode>> {
        let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT name, internal_address, edge_endpoint FROM nodes WHERE approved = 1 \
             ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, internal, edge_endpoint)| ZoneNode {
                name,
                internal_address: internal.and_then(|a| a.parse().ok()),
                edge_endpoint,
            })
            .collect())
    }

    async fn application_names(&self, ids: &[String]) -> StoreResult<HashMap<String, String>> {
        let mut names = HashMap::new();
        for id in ids {
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM applications WHERE id = ?")
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await?;
            if let Some(name) = name {
                names.insert(id.clone(), name);
            }
        }
        Ok(names)
    }
}
