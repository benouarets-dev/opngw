//! Inbound mail on edges (M26, ADR-0111): an ESMTP listener with STARTTLS for the routing domains
//! of tenants. The edge checks SPF, DKIM and DMARC of each message, enforces size and abuse limits
//! and asks the control plane (`opngw.mail.v1.Mail`) about every recipient and message; it stores
//! nothing. The control plane forwards, drops or hands the message to an application.

pub mod auth;
pub mod client;
mod smtp;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;

use opngw_proto::mail::{DeliverResponse, InboundMessage, RecipientRequest, Verdict};

pub use smtp::SmtpServer;

/// A boxed future, for the object-safe [`Inbound`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where the listener asks about recipients and hands over messages: the control plane over the
/// node channel ([`client::ControlInbound`]), or a stand-in in tests.
pub trait Inbound: Send + Sync + std::fmt::Debug + 'static {
    /// Whether `request.recipient` is accepted (asked at `RCPT TO`).
    ///
    /// # Errors
    ///
    /// Returns why the question could not be asked (answered `451` to the client).
    fn recipient(&self, request: RecipientRequest) -> BoxFuture<'_, Result<Verdict, String>>;

    /// Routes a received message and answers per recipient.
    ///
    /// # Errors
    ///
    /// Returns why the message could not be handed over (answered `451` to the client).
    fn deliver(&self, message: InboundMessage) -> BoxFuture<'_, Result<DeliverResponse, String>>;
}

/// An SMTP answer.
#[must_use]
pub fn verdict(code: u32, enhanced: &str, message: &str) -> Verdict {
    Verdict {
        code,
        enhanced: enhanced.to_owned(),
        message: message.to_owned(),
    }
}
