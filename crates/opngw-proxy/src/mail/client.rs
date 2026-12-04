//! The control plane's `Mail` service over the node channel (ADR-0111): one connection, opened
//! on first use and again after a transport error.

use opngw_core::config::SyncClientConfig;
use opngw_proto::mail::mail_client::MailClient;
use opngw_proto::mail::{DeliverResponse, InboundMessage, RecipientRequest, Verdict};
use tokio::sync::Mutex;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::transport::Channel;

use super::{BoxFuture, Inbound};

/// Messages up to 25 MiB plus the envelope.
const MAX_MESSAGE: usize = 32 * 1024 * 1024;

/// [`Inbound`] through the control plane.
#[derive(Debug)]
pub struct ControlInbound {
    config: SyncClientConfig,
    session: Mutex<Option<(MailClient<Channel>, MetadataValue<Ascii>)>>,
}

impl ControlInbound {
    #[must_use]
    pub fn new(config: SyncClientConfig) -> Self {
        Self {
            config,
            session: Mutex::new(None),
        }
    }

    async fn client(&self) -> Result<(MailClient<Channel>, MetadataValue<Ascii>), String> {
        let mut session = self.session.lock().await;
        if let Some(open) = session.as_ref() {
            return Ok(open.clone());
        }
        let (channel, token) = crate::sync::node_channel(&self.config)
            .await
            .map_err(|e| e.to_string())?;
        let client = MailClient::new(channel)
            .max_encoding_message_size(MAX_MESSAGE)
            .max_decoding_message_size(MAX_MESSAGE);
        *session = Some((client.clone(), token.clone()));
        Ok((client, token))
    }

    async fn forget(&self) {
        *self.session.lock().await = None;
    }

    async fn call<T, R, F, Fut>(&self, message: T, method: F) -> Result<R, String>
    where
        F: FnOnce(MailClient<Channel>, tonic::Request<T>) -> Fut,
        Fut: std::future::Future<Output = Result<tonic::Response<R>, tonic::Status>>,
    {
        let (client, token) = self.client().await?;
        let mut request = tonic::Request::new(message);
        request.metadata_mut().insert("authorization", token);
        match method(client, request).await {
            Ok(response) => Ok(response.into_inner()),
            Err(status) => {
                if matches!(
                    status.code(),
                    tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Unauthenticated
                ) {
                    self.forget().await;
                }
                Err(format!("{:?}: {}", status.code(), status.message()))
            }
        }
    }
}

impl Inbound for ControlInbound {
    fn recipient(&self, request: RecipientRequest) -> BoxFuture<'_, Result<Verdict, String>> {
        Box::pin(self.call(request, |mut client, request| async move {
            client.recipient(request).await
        }))
    }

    fn deliver(&self, message: InboundMessage) -> BoxFuture<'_, Result<DeliverResponse, String>> {
        Box::pin(self.call(message, |mut client, request| async move {
            client.deliver(request).await
        }))
    }
}
