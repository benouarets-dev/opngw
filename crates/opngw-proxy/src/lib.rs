//! Proxy building blocks: request pipeline, load balancing, health checks (PLAN §5).
//!
//! Built on hyper + tower + rustls (ADR-0007). Every buffer and timeout is bounded by
//! [`opngw_core::config::Limits`].

pub mod app_metrics;
pub mod auth;
pub mod bindings;
pub mod bot;
pub mod bucket;
pub mod cache;
pub mod certs;
pub mod challenge;
pub mod connlimit;
pub mod crawler;
pub mod ddos;
pub mod discovery;
pub mod dns;
pub mod edge;
pub mod events;
pub mod firewall;
pub mod forwarded;
pub mod geoip;
pub mod gossip;
pub mod h3_server;
pub mod health;
pub mod hello;
pub mod host_limit;
pub mod images;
pub mod leaked;
pub mod mail;
pub mod metrics;
pub mod mtls;
pub mod nodeid;
pub mod pool;
pub mod proxy;
pub mod quota;
pub mod ratelimit;
pub mod regional;
pub mod router;
pub mod routing;
pub mod sampler;
pub mod scripts;
pub mod sequence;
pub mod server;
pub mod spam;
pub mod sync;
pub mod tls;
pub mod transform;
pub mod turn;
mod unfinished;
pub mod upgrade;
pub mod upstream;
pub mod usage;
pub mod versions;
pub mod waiting_room;
pub mod wake;
pub mod wasm;
pub mod zero_trust;

pub use server::{Server, ServerError};
