//! Queries to the logs that gateways keep for tenants pinned to their region (ADR-0042). Each
//! gateway keeps a query stream open; questions go to every connected gateway of a region and the
//! answers are merged by the caller. Nothing is stored in the control plane.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use opngw_proto::sync::{Query, QueryAnswer};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Time a gateway has to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

struct Connected {
    role: opngw_core::NodeRole,
    region: Option<String>,
    generation: u64,
    queries: mpsc::Sender<Query>,
}

/// Connected gateways and the queries waiting for their answers.
#[derive(Default)]
pub struct QueryRouter {
    nodes: Mutex<HashMap<Uuid, Connected>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<QueryAnswer>>>,
    next: AtomicU64,
}

impl std::fmt::Debug for QueryRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryRouter").finish_non_exhaustive()
    }
}

/// Answers of the gateways of a region.
#[derive(Debug, Default)]
pub struct Answers {
    /// Payloads of the gateways that answered.
    pub payloads: Vec<Vec<u8>>,
    /// Gateways that did not answer in time or reported an error.
    pub missing: usize,
}

impl QueryRouter {
    /// Registers the query stream of a node; returns its generation for [`Self::unregister`].
    pub fn register(
        &self,
        node: Uuid,
        role: opngw_core::NodeRole,
        region: Option<String>,
        queries: mpsc::Sender<Query>,
    ) -> u64 {
        let generation = self.next.fetch_add(1, Ordering::Relaxed);
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                node,
                Connected {
                    role,
                    region,
                    generation,
                    queries,
                },
            );
        generation
    }

    /// Removes a gateway's stream unless it has reconnected meanwhile.
    pub fn unregister(&self, node: Uuid, generation: u64) {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        if nodes.get(&node).is_some_and(|c| c.generation == generation) {
            nodes.remove(&node);
        }
    }

    /// Delivers an answer to the waiting query.
    pub fn answer(&self, answer: QueryAnswer) {
        let waiting = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&answer.id);
        if let Some(waiting) = waiting {
            let _ = waiting.send(answer);
        }
    }

    /// Connected gateways of `region`.
    pub fn nodes_in(&self, region: &str) -> Vec<Uuid> {
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, c)| {
                c.role == opngw_core::NodeRole::Gateway && c.region.as_deref() == Some(region)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Asks one gateway; `None` if it is not connected, does not answer in time or fails.
    pub async fn ask_node(
        &self,
        node: Uuid,
        tenant: Uuid,
        kind: &str,
        filter: &[u8],
    ) -> Option<Vec<u8>> {
        let target = self
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&node)
            .map(|c| c.queries.clone())?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, tx);
        let query = Query {
            id,
            tenant: tenant.to_string(),
            kind: kind.to_owned(),
            filter: filter.to_vec(),
        };
        let answer = if target.send(query).await.is_ok() {
            tokio::time::timeout(TIMEOUT, rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        answer.filter(|a| a.error.is_empty()).map(|a| a.payload)
    }

    /// Asks every connected gateway of `region`; waits up to five seconds for each.
    pub async fn ask(&self, region: &str, tenant: Uuid, kind: &str, filter: &[u8]) -> Answers {
        let targets: Vec<mpsc::Sender<Query>> = self
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|c| {
                c.role == opngw_core::NodeRole::Gateway && c.region.as_deref() == Some(region)
            })
            .map(|c| c.queries.clone())
            .collect();
        self.ask_targets(targets, tenant, kind, filter).await
    }

    /// Asks every connected gateway regardless of region (unpinned tenants, e.g. traffic samples).
    pub async fn ask_all(&self, tenant: Uuid, kind: &str, filter: &[u8]) -> Answers {
        let targets: Vec<mpsc::Sender<Query>> = self
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|c| c.role == opngw_core::NodeRole::Gateway)
            .map(|c| c.queries.clone())
            .collect();
        self.ask_targets(targets, tenant, kind, filter).await
    }

    /// Asks every connected edge and gateway node (used for tiered L1 + L2 cache purges, M13).
    pub async fn ask_all_nodes(&self, tenant: Uuid, kind: &str, filter: &[u8]) -> Answers {
        let targets: Vec<mpsc::Sender<Query>> = self
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|c| c.queries.clone())
            .collect();
        self.ask_targets(targets, tenant, kind, filter).await
    }

    async fn ask_targets(
        &self,
        targets: Vec<mpsc::Sender<Query>>,
        tenant: Uuid,
        kind: &str,
        filter: &[u8],
    ) -> Answers {
        let mut waiting = Vec::new();
        for target in targets {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id, tx);
            let query = Query {
                id,
                tenant: tenant.to_string(),
                kind: kind.to_owned(),
                filter: filter.to_vec(),
            };
            if target.send(query).await.is_ok() {
                waiting.push((id, rx));
            } else {
                self.pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                waiting.push((id, oneshot::channel().1));
            }
        }
        let mut answers = Answers::default();
        for (id, rx) in waiting {
            match tokio::time::timeout(TIMEOUT, rx).await {
                Ok(Ok(answer)) if answer.error.is_empty() => answers.payloads.push(answer.payload),
                Ok(Ok(answer)) => {
                    tracing::warn!(error = answer.error, "regional query failed on a gateway");
                    answers.missing += 1;
                }
                _ => {
                    self.pending
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&id);
                    answers.missing += 1;
                }
            }
        }
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_the_gateways_of_a_region() {
        let router = std::sync::Arc::new(QueryRouter::default());
        let (eu_tx, mut eu_rx) = mpsc::channel(4);
        let (us_tx, mut us_rx) = mpsc::channel(4);
        let eu = Uuid::now_v7();
        router.register(eu, opngw_core::NodeRole::Gateway, Some("eu".into()), eu_tx);
        router.register(
            Uuid::now_v7(),
            opngw_core::NodeRole::Gateway,
            Some("us".into()),
            us_tx,
        );
        let answering = std::sync::Arc::clone(&router);
        tokio::spawn(async move {
            let query = eu_rx.recv().await.unwrap();
            assert_eq!(query.kind, "traffic");
            answering.answer(QueryAnswer {
                id: query.id,
                payload: b"[1]".to_vec(),
                error: String::new(),
            });
        });
        let answers = router.ask("eu", Uuid::nil(), "traffic", b"{}").await;
        assert_eq!(
            (answers.payloads, answers.missing),
            (vec![b"[1]".to_vec()], 0)
        );
        assert!(us_rx.try_recv().is_err(), "other regions are not asked");

        // A gateway that reconnected keeps its registration.
        let (tx, _rx) = mpsc::channel(1);
        let old = router.register(
            eu,
            opngw_core::NodeRole::Gateway,
            Some("eu".into()),
            tx.clone(),
        );
        let new = router.register(eu, opngw_core::NodeRole::Gateway, Some("eu".into()), tx);
        router.unregister(eu, old);
        assert!(
            router
                .nodes
                .lock()
                .unwrap()
                .get(&eu)
                .is_some_and(|c| c.generation == new)
        );
    }
}
