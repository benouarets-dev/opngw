//! Plain HTTP/1.1 upstream: `/1k` and `/64k` return fixed bodies of that size.

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let small = Bytes::from(vec![b'a'; 1024]);
    let large = Bytes::from(vec![b'a'; 64 * 1024]);
    let listener = TcpListener::bind("127.0.0.1:9000").await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let (small, large) = (small.clone(), large.clone());
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let body = if req.uri().path() == "/64k" { large.clone() } else { small.clone() };
                async move { Ok::<_, Infallible>(Response::new(Full::new(body))) }
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}
