//! Host normalization, path checks and routing must never panic, and a forwarded path always
//! starts with `/`.
#![no_main]

use std::sync::{Arc, LazyLock};

use libfuzzer_sys::fuzz_target;
use opngw_core::config::RouteConfig;
use opngw_proxy::pool::Pool;
use opngw_proxy::router::{Router, is_safe_path, normalize_request_host};

static ROUTER: LazyLock<Router> = LazyLock::new(|| {
    let route = |host: Option<&str>, prefix: &str, strip_prefix| RouteConfig {
        host: host.map(str::to_owned),
        prefix: prefix.to_owned(),
        pool: "p".to_owned(),
        strip_prefix,
        access: opngw_core::auth::RouteAccess {
            public: true,
            ..Default::default()
        },
        tenant: None,
        api: None,
        rate_limits: Vec::new(),
        quotas: Vec::new(),
        max_body_bytes: None,
        schema: None,
        crs: None,
        version: None,
        timeout_ms: None,
        retries: None,
        rewrite: None,
        cors: None,
        websockets: false,
        region: None,
        waiting_room: None,
        cache: None,
        wasm_plugins: Vec::new(),
        bucket: None,
        bucket_cors: Vec::new(),
    };
    let routes = [
        route(None, "/", false),
        route(None, "/auth", true),
        route(Some("*.example.com"), "/users", true),
        route(Some("api.example.com"), "/users/admin", false),
    ];
    Router::new(&routes, |name| {
        Arc::new(Pool::new(name, &["127.0.0.1:1".to_owned()]))
    })
    .unwrap_or_else(|e| panic!("fixed routes are valid: {e}"))
});

fuzz_target!(|data: (&str, &str)| {
    let (host, path) = data;
    let host = normalize_request_host(host);
    if !is_safe_path(path) {
        return;
    }
    if let Some(route) = ROUTER.find(host.as_deref(), path) {
        assert!(route.upstream_path(path).starts_with('/'));
    }
});
