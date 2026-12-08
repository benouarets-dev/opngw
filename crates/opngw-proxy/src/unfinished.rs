//! Access-log lines for requests that end without a complete answer: the client resets the
//! stream or closes the connection while the gateway still works on the request (status 499,
//! phase `request`), or while the response body is still being sent (the response's status,
//! phase `response_body`), or the body fails on the way (outcome `error`). Without them such a
//! request leaves no trace: the regular access line is written once the response is ready.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http::Method;
use hyper::body::{Body as HttpBody, Frame, SizeHint};

use crate::proxy::{Body, BoxError};

/// Status logged for a request the client gave up before the response (nginx's convention).
pub(crate) const CLIENT_CLOSED: u16 = 499;

/// What identifies a request in the access log.
#[derive(Debug, Clone)]
pub(crate) struct AccessLine {
    pub request_id: String,
    pub method: Method,
    pub version: http::Version,
    pub client: String,
    pub start: Instant,
}

impl AccessLine {
    fn log(&self, route: &str, status: u16, outcome: &'static str, phase: &'static str) {
        let duration_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
        tracing::info!(
            target: "opngw::access",
            request_id = %self.request_id,
            method = %self.method,
            version = ?self.version,
            route,
            client = %self.client,
            status,
            outcome,
            phase,
            duration_us,
        );
    }
}

/// Logs the request as reset (499) when dropped before [`RequestGuard::finish`]: the server
/// drops the handler's future when the client resets the stream or the connection goes away.
pub(crate) struct RequestGuard {
    line: Option<AccessLine>,
}

impl RequestGuard {
    pub(crate) fn new(line: AccessLine) -> Self {
        Self { line: Some(line) }
    }

    /// The response is ready; the regular access line takes over.
    pub(crate) fn finish(mut self) -> AccessLine {
        self.line
            .take()
            .unwrap_or_else(|| unreachable!("finished once"))
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if let Some(line) = self.line.take() {
            line.log("none", CLIENT_CLOSED, "reset", "request");
        }
    }
}

/// A response body that logs when it is dropped before its end (the client reset the stream
/// or closed the connection mid-body) or when it fails.
pub(crate) struct LoggedBody {
    inner: Body,
    pending: Option<(AccessLine, String, u16)>,
}

impl LoggedBody {
    pub(crate) fn wrap(inner: Body, line: AccessLine, route: &str, status: u16) -> Body {
        if inner.is_end_stream() {
            return inner;
        }
        http_body_util::BodyExt::boxed(Self {
            inner,
            pending: Some((line, route.to_owned(), status)),
        })
    }
}

impl HttpBody for LoggedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => this.pending = None,
            Poll::Ready(Some(Err(_))) => {
                if let Some((line, route, status)) = this.pending.take() {
                    line.log(&route, status, "error", "response_body");
                }
            }
            Poll::Ready(Some(Ok(_))) if this.inner.is_end_stream() => this.pending = None,
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for LoggedBody {
    fn drop(&mut self) {
        if let Some((line, route, status)) = self.pending.take()
            && !self.inner.is_end_stream()
        {
            line.log(&route, status, "reset", "response_body");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use http_body_util::BodyExt as _;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::proxy::full;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    impl Captured {
        fn lines(&self) -> Vec<serde_json::Value> {
            let bytes = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            String::from_utf8(bytes)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        }
    }

    fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
        let out = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_writer(out.clone())
            .finish();
        (out, tracing::subscriber::set_default(subscriber))
    }

    fn line() -> AccessLine {
        AccessLine {
            request_id: "rid".to_owned(),
            method: Method::DELETE,
            version: http::Version::HTTP_2,
            client: "192.0.2.0/24".to_owned(),
            start: Instant::now(),
        }
    }

    #[test]
    fn a_request_dropped_before_its_response_is_logged_as_reset() {
        let (out, _guard) = capture();
        drop(RequestGuard::new(line()));
        let lines = out.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["status"], 499);
        assert_eq!(lines[0]["outcome"], "reset");
        assert_eq!(lines[0]["phase"], "request");
        assert_eq!(lines[0]["method"], "DELETE");
        assert_eq!(lines[0]["request_id"], "rid");

        // A finished request leaves the line to the regular access log.
        let finished = RequestGuard::new(line()).finish();
        drop(finished);
        assert_eq!(out.lines().len(), 1);
    }

    #[tokio::test]
    async fn a_body_dropped_mid_stream_is_logged_and_a_complete_one_is_not() {
        let (out, _guard) = capture();
        let complete = LoggedBody::wrap(full("done"), line(), "app.example/", 200);
        assert_eq!(complete.collect().await.unwrap().to_bytes(), "done");
        assert!(out.lines().is_empty(), "{:?}", out.lines());

        let (mut tx, rx) = futures_channel_body();
        tx.push(Bytes::from_static(b"part"));
        let mut cut = LoggedBody::wrap(rx, line(), "app.example/", 200);
        let first = cut.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), "part");
        drop(cut);
        let lines = out.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["status"], 200);
        assert_eq!(lines[0]["outcome"], "reset");
        assert_eq!(lines[0]["phase"], "response_body");
        assert_eq!(lines[0]["route"], "app.example/");
    }

    /// A body that yields the pushed chunks and then stays open.
    fn futures_channel_body() -> (Chunks, Body) {
        let chunks = Chunks::default();
        let body = OpenBody(chunks.clone());
        (chunks, http_body_util::BodyExt::boxed(body))
    }

    #[derive(Clone, Default)]
    struct Chunks(Arc<Mutex<Vec<Bytes>>>);

    impl Chunks {
        fn push(&mut self, b: Bytes) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(b);
        }
    }

    struct OpenBody(Chunks);

    impl HttpBody for OpenBody {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let mut chunks = self
                .0
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if chunks.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(Some(Ok(Frame::data(chunks.remove(0)))))
            }
        }
    }
}
