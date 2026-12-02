//! Variant B: Pingora with the rustls backend. Same upstream, 4 worker threads, same pool size as A.

use async_trait::async_trait;
use pingora::prelude::*;
use pingora::server::configuration::ServerConf;

struct Proxy;

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(&self, _: &mut Session, (): &mut ()) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new("127.0.0.1:9000", false, String::new())))
    }
}

fn main() -> anyhow::Result<()> {
    let conf = ServerConf {
        threads: 4,
        upstream_keepalive_pool_size: 4096,
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let mut service = http_proxy_service(&server.configuration, Proxy);
    let mut tls = pingora::listeners::tls::TlsSettings::intermediate("cert.pem", "key.pem")?;
    tls.enable_h2();
    service.add_tls_with_settings("127.0.0.1:8444", None, tls);
    server.add_service(service);
    server.run_forever();
}
