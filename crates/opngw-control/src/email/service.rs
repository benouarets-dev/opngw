//! The `opngw.mail.v1.Mail` service (ADR-0111): edges that receive mail ask about recipients and
//! hand over messages; authenticated with the node token like the sync API, approved edge and
//! gateway nodes only (gateways of single-host installations receive mail, ADR-0157).

use std::sync::Arc;

use opngw_proto::mail::mail_server::{Mail, MailServer};
use opngw_proto::mail::{DeliverResponse, InboundMessage, RecipientRequest, Verdict};
use tonic::{Request, Response, Status};

use crate::api::AppState;
use crate::auth::hash_token;
use crate::store::ConfigStore;

/// Largest request: a message of 25 MiB with its envelope.
pub const MAX_REQUEST: usize = 32 * 1024 * 1024;

/// The service of a control plane.
#[derive(Debug, Clone)]
pub struct MailService {
    store: Arc<dyn ConfigStore>,
    state: Arc<AppState>,
}

impl MailService {
    #[must_use]
    pub fn new(store: Arc<dyn ConfigStore>, state: Arc<AppState>) -> Self {
        Self { store, state }
    }

    /// The gRPC server with the message size limit of inbound mail.
    #[must_use]
    pub fn server(self) -> MailServer<Self> {
        MailServer::new(self).max_decoding_message_size(MAX_REQUEST)
    }

    async fn authenticate<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("node token required"))?;
        let node = match self.store.node_by_token(&hash_token(token)).await {
            Ok(Some(node)) if node.approved => node,
            Ok(Some(_)) => {
                return Err(Status::failed_precondition(
                    "the node waits for approval in the console",
                ));
            }
            Ok(None) => return Err(Status::unauthenticated("unknown node token")),
            Err(error) => {
                tracing::error!(%error, "node lookup failed");
                return Err(Status::internal("internal error"));
            }
        };
        if !matches!(
            node.role,
            opngw_core::NodeRole::Edge | opngw_core::NodeRole::Gateway
        ) {
            return Err(Status::permission_denied(format!(
                "not available to {} nodes",
                node.role.as_str()
            )));
        }
        if self
            .state
            .email
            .as_ref()
            .and_then(|e| e.routing.as_ref())
            .is_none()
        {
            return Err(Status::unavailable(
                "email routing is not configured ([email.routing])",
            ));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl Mail for MailService {
    async fn recipient(
        &self,
        request: Request<RecipientRequest>,
    ) -> Result<Response<Verdict>, Status> {
        self.authenticate(&request).await?;
        Ok(Response::new(
            super::routing::recipient(&self.state, request.into_inner()).await,
        ))
    }

    async fn deliver(
        &self,
        request: Request<InboundMessage>,
    ) -> Result<Response<DeliverResponse>, Status> {
        self.authenticate(&request).await?;
        Ok(Response::new(
            super::routing::deliver(&self.state, request.into_inner()).await,
        ))
    }
}
