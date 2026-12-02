//! Records the TLS `ClientHello` while rustls reads it, for the JA4 fingerprint and the bot score
//! (`opngw_waf::tls`). The wrapper only copies the first bytes it passes through; once the
//! `ClientHello` is parsed (or turns out invalid or too large) it stops and frees the copy.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use opngw_waf::tls::{ClientHello, MAX_HELLO, Peek, peek};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A stream that records its first bytes until the `ClientHello` is complete.
#[derive(Debug)]
pub struct Recorder<S> {
    inner: S,
    recorded: Option<Vec<u8>>,
    hello: Option<Arc<ClientHello>>,
}

impl<S> Recorder<S> {
    /// Starts recording.
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            recorded: Some(Vec::new()),
            hello: None,
        }
    }

    /// The parsed `ClientHello`, if it was valid.
    #[must_use]
    pub fn hello(&self) -> Option<Arc<ClientHello>> {
        self.hello.clone()
    }

    fn record(&mut self, bytes: &[u8]) {
        let Some(recorded) = self.recorded.as_mut() else {
            return;
        };
        recorded.extend_from_slice(bytes);
        match peek(recorded) {
            Peek::NeedMore(n) if n <= 2 * MAX_HELLO => {}
            Peek::Hello(hello) => {
                self.hello = Some(Arc::new(hello));
                self.recorded = None;
            }
            Peek::NeedMore(_) | Peek::Invalid => self.recorded = None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Recorder<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if this.recorded.is_some() && buf.filled().len() > before {
            let fresh = buf.filled()[before..].to_vec();
            this.record(&fresh);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recorder<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
