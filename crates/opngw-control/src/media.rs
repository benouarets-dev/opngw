//! Media nodes (ADR-0155): the hub of connected media nodes, placement of an app's sessions and
//! the `opngw.media.v1.Media` service. Calls of the SFU API travel to the node over the stream the
//! node opened; answers come back by call id.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use opngw_core::NodeRole;
use opngw_proto::media::media_server::{Media, MediaServer};
use opngw_proto::media::{Call, MediaDown, MediaUp, SessionReport};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use crate::auth::hash_token;
use crate::store::{ConfigStore, RealtimeUsageCount};

/// How long a call may take on the node.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct NodeConn {
    name: String,
    region: Option<String>,
    public_address: String,
    tx: mpsc::Sender<Result<MediaDown, Status>>,
    sessions: Vec<SessionReport>,
}

/// Why a call did not reach an SFU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// No media node is connected.
    NoNode,
    /// The session's node is gone.
    Gone,
    /// The node did not answer in time.
    Timeout,
}

/// Connected media nodes and calls waiting for their answer.
#[derive(Debug, Default)]
pub struct MediaHub {
    nodes: Mutex<HashMap<Uuid, NodeConn>>,
    pending: Mutex<HashMap<String, oneshot::Sender<(u16, String)>>>,
    /// Recordings being written into buckets (ADR-0155 §4).
    pub recordings: tokio::sync::Mutex<HashMap<String, Recording>>,
}

/// Part size of the multipart uploads of recordings.
const PART_BYTES: usize = 8 << 20;

/// A recording into a tenant's bucket: one object per track, uploaded in parts.
#[derive(Debug)]
pub struct Recording {
    pub client: crate::bucket_objects::BucketClient,
    pub bucket: String,
    /// `<prefix><session>/`.
    pub prefix: String,
    pub started: String,
    pub tracks: HashMap<String, Upload>,
}

/// One track's object.
#[derive(Debug, Default)]
pub struct Upload {
    pub key: String,
    pub upload: String,
    pub parts: Vec<(u32, String)>,
    pub buffer: Vec<u8>,
    pub failed: bool,
}

impl MediaHub {
    /// Writes a recorded chunk: parts of 8 MiB, the object completed with the last chunk.
    pub async fn chunk(&self, chunk: opngw_proto::media::RecordingChunk) {
        let mut recordings = self.recordings.lock().await;
        let Some(rec) = recordings.get_mut(&chunk.recording) else {
            return;
        };
        let safe: String = chunk
            .track
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let key = format!("{}{safe}-{}.{}", rec.prefix, rec.started, chunk.extension);
        let (client, bucket) = (&rec.client, rec.bucket.clone());
        let upload = rec.tracks.entry(chunk.track.clone()).or_default();
        if upload.failed {
            return;
        }
        if upload.upload.is_empty() {
            match client
                .create_upload(&bucket, &key, Some("application/octet-stream"))
                .await
            {
                Ok(id) => {
                    upload.upload = id;
                    upload.key = key;
                }
                Err(error) => {
                    tracing::warn!(?error, "recording: cannot start the upload");
                    upload.failed = true;
                    return;
                }
            }
        }
        upload.buffer.extend_from_slice(&chunk.data);
        if upload.buffer.len() >= PART_BYTES || chunk.last {
            let number = u32::try_from(upload.parts.len() + 1).unwrap_or(u32::MAX);
            let body = bytes::Bytes::from(std::mem::take(&mut upload.buffer));
            match client
                .upload_part(&bucket, &upload.key, &upload.upload, number, body)
                .await
            {
                Ok(etag) => upload.parts.push((number, etag)),
                Err(error) => {
                    tracing::warn!(?error, "recording: a part failed");
                    upload.failed = true;
                    return;
                }
            }
        }
        if chunk.last {
            if let Err(error) = client
                .complete_upload(&bucket, &upload.key, &upload.upload, &upload.parts)
                .await
            {
                tracing::warn!(?error, "recording: cannot complete the object");
            }
            rec.tracks.remove(&chunk.track);
        }
    }
}

/// The node part of a session id: the first 8 hex digits of the node id.
fn short(node: Uuid) -> String {
    node.simple().to_string()[..8].to_owned()
}

impl MediaHub {
    /// Media addresses of the connected nodes (for the edges' TURN peer filter).
    #[must_use]
    pub fn public_addresses(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|n| n.public_address.clone())
            .filter(|a| !a.is_empty())
            .collect();
        out.sort();
        out
    }

    /// Open sessions of a tenant: `(node name, session)`.
    #[must_use]
    pub fn sessions(&self, tenant: &str) -> Vec<(String, SessionReport)> {
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<(String, SessionReport)> = nodes
            .values()
            .flat_map(|n| {
                n.sessions
                    .iter()
                    .filter(|s| s.tenant == tenant)
                    .map(|s| (n.name.clone(), s.clone()))
            })
            .collect();
        out.sort_by_key(|(_, s)| std::cmp::Reverse(s.created_ms));
        out
    }

    /// The node of an app: rendezvous hashing over the connected nodes, the tenant's region
    /// first.
    fn place(&self, app: &str, region: Option<&str>) -> Option<Uuid> {
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let score = |id: &Uuid| {
            let d = ring::digest::digest(&ring::digest::SHA256, format!("{app}/{id}").as_bytes());
            u64::from_be_bytes(d.as_ref()[..8].try_into().unwrap_or([0; 8]))
        };
        let regional: Vec<&Uuid> = nodes
            .iter()
            .filter(|(_, n)| region.is_some() && n.region.as_deref() == region)
            .map(|(id, _)| id)
            .collect();
        let pool: Vec<&Uuid> = if regional.is_empty() {
            nodes.keys().collect()
        } else {
            regional
        };
        pool.into_iter().max_by_key(|id| score(id)).copied()
    }

    /// A new session id on the app's node.
    ///
    /// # Errors
    ///
    /// `NoNode` without a connected media node.
    pub fn new_session_id(&self, app: &str, region: Option<&str>) -> Result<String, CallError> {
        let node = self.place(app, region).ok_or(CallError::NoNode)?;
        Ok(format!("{}{}", short(node), Uuid::new_v4().simple()))
    }

    fn node_of(&self, session: &str) -> Option<(Uuid, mpsc::Sender<Result<MediaDown, Status>>)> {
        let prefix = session.get(..8)?;
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        nodes
            .iter()
            .find(|(id, _)| short(**id) == prefix)
            .map(|(id, n)| (*id, n.tx.clone()))
    }

    /// One SFU call; answers the node's status and JSON body.
    ///
    /// # Errors
    ///
    /// The session's node is not connected or does not answer in time.
    pub async fn call(
        &self,
        (app, tenant): (&str, &str),
        op: &str,
        session: &str,
        body: &serde_json::Value,
    ) -> Result<(u16, serde_json::Value), CallError> {
        let (_, tx) = self.node_of(session).ok_or(CallError::Gone)?;
        let id = Uuid::new_v4().to_string();
        let (answer_tx, answer_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), answer_tx);
        let call = Call {
            id: id.clone(),
            app: app.to_owned(),
            tenant: tenant.to_owned(),
            op: op.to_owned(),
            session: session.to_owned(),
            body: body.to_string(),
        };
        if tx.send(Ok(MediaDown { call: Some(call) })).await.is_err() {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
            return Err(CallError::Gone);
        }
        let answer = tokio::time::timeout(CALL_TIMEOUT, answer_rx).await;
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        match answer {
            Ok(Ok((status, body))) => Ok((
                status,
                serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
            )),
            Ok(Err(_)) => Err(CallError::Gone),
            Err(_) => Err(CallError::Timeout),
        }
    }

    fn answered(&self, id: &str, status: u32, body: String) {
        if let Some(tx) = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
        {
            let _ = tx.send((u16::try_from(status).unwrap_or(502), body));
        }
    }
}

/// The `Media` gRPC service.
#[derive(Debug, Clone)]
pub struct MediaService {
    pub hub: Arc<MediaHub>,
    pub store: Arc<dyn ConfigStore>,
}

impl MediaService {
    /// The service for the sync listener.
    #[must_use]
    pub fn server(self) -> MediaServer<Self> {
        MediaServer::new(self)
    }
}

type DownStream = Pin<Box<dyn Stream<Item = Result<MediaDown, Status>> + Send>>;

#[tonic::async_trait]
impl Media for MediaService {
    type AttachStream = DownStream;

    async fn attach(
        &self,
        request: Request<Streaming<MediaUp>>,
    ) -> Result<Response<Self::AttachStream>, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("node token required"))?;
        let node = match self.store.node_by_token(&hash_token(token)).await {
            Ok(Some(node)) if !node.approved => {
                return Err(Status::failed_precondition(
                    "the node waits for approval in the console",
                ));
            }
            Ok(Some(node)) if node.role != NodeRole::Media => {
                return Err(Status::permission_denied("only media nodes run the SFU"));
            }
            Ok(Some(node)) => node,
            Ok(None) => return Err(Status::unauthenticated("unknown node token")),
            Err(_) => return Err(Status::internal("internal error")),
        };
        let mut incoming = request.into_inner();
        let (tx, rx) = mpsc::channel(256);
        let (hub, store) = (Arc::clone(&self.hub), Arc::clone(&self.store));
        tokio::spawn(async move {
            let mut registered = false;
            while let Ok(Some(up)) = incoming.message().await {
                if let Some(hello) = up.hello {
                    let _ = store.node_seen(node.id, &hello.software_version).await;
                    tracing::info!(node = %node.name, address = hello.public_address, "media node connected");
                    hub.nodes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(
                            node.id,
                            NodeConn {
                                name: node.name.clone(),
                                region: node.region.clone(),
                                public_address: hello.public_address,
                                tx: tx.clone(),
                                sessions: Vec::new(),
                            },
                        );
                    registered = true;
                }
                if let Some(answer) = up.answer {
                    hub.answered(&answer.id, answer.status, answer.body);
                }
                if let Some(chunk) = up.chunk {
                    hub.chunk(chunk).await;
                }
                if let Some(report) = up.report {
                    if let Some(conn) = hub
                        .nodes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_mut(&node.id)
                    {
                        conn.sessions = report.sessions;
                    }
                    let usage: Vec<RealtimeUsageCount> = report
                        .usage
                        .into_iter()
                        .filter(|u| u.day.len() == 10)
                        .map(|u| RealtimeUsageCount {
                            tenant: u.tenant,
                            day: u.day,
                            kind: "sfu",
                            subject: u.app,
                            count: u.sessions,
                            bytes_in: u.bytes_in,
                            bytes_out: u.bytes_out,
                            seconds: u.track_seconds,
                        })
                        .collect();
                    if let Err(error) = store.add_realtime_usage(&usage).await {
                        tracing::warn!(%error, "media usage not stored");
                    }
                }
            }
            if registered {
                hub.nodes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&node.id);
                tracing::info!(node = %node.name, "media node disconnected");
            }
        });
        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Ok(Response::new(Box::pin(stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake node: answers every call with its op and session.
    fn fake(hub: &Arc<MediaHub>, region: &str) -> Uuid {
        let id = Uuid::now_v7();
        let address = format!("192.0.2.{}:3480", hub.nodes.lock().unwrap().len());
        let (tx, mut rx) = mpsc::channel::<Result<MediaDown, Status>>(8);
        hub.nodes.lock().unwrap().insert(
            id,
            NodeConn {
                name: format!("media-{region}"),
                region: Some(region.into()),
                public_address: address,
                tx,
                sessions: Vec::new(),
            },
        );
        let hub = Arc::clone(hub);
        tokio::spawn(async move {
            while let Some(Ok(MediaDown { call: Some(call) })) = rx.recv().await {
                let body =
                    serde_json::json!({ "op": call.op, "session": call.session, "app": call.app });
                hub.answered(&call.id, 201, body.to_string());
            }
        });
        id
    }

    #[tokio::test]
    async fn calls_reach_the_session_node_and_apps_stay_on_one_node() {
        let hub = Arc::new(MediaHub::default());
        assert_eq!(hub.new_session_id("app", None), Err(CallError::NoNode));
        let eu = fake(&hub, "eu");
        let _us = fake(&hub, "us");
        // The tenant's region first; the same app always lands on the same node.
        let a = hub.new_session_id("app", Some("eu")).unwrap();
        assert!(a.starts_with(&short(eu)));
        let b = hub.new_session_id("app", None).unwrap();
        let c = hub.new_session_id("app", None).unwrap();
        assert_eq!(b[..8], c[..8]);
        let (status, body) = hub
            .call(("app", "t"), "tracks/new", &a, &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert_eq!(body["op"], "tracks/new");
        assert_eq!(body["session"], a.as_str());
        assert_eq!(
            hub.call(("app", "t"), "get", "ffffffff-none", &serde_json::json!({}))
                .await,
            Err(CallError::Gone)
        );
        assert_eq!(hub.public_addresses().len(), 2);
    }
}
