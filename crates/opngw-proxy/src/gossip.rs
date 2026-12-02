//! Rate limit counts shared within a region (D5, ADR-0025): every gateway sends the increments it
//! counted since its last message to the other gateways of its region, over node mTLS to their
//! edge listeners. Membership comes from the snapshot (approved gateways with an edge listener
//! and the same region), so no separate membership protocol is needed.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use tokio::sync::watch;

use crate::edge::Clients;
use crate::nodeid::{Role, node_id};
use crate::proxy::{Body, Gateway, full};
use crate::ratelimit::{self, MAX_DELTAS};
use crate::routing::Routing;

/// Path on the edge listener that takes counts from the gateways of the region.
pub const PATH: &str = "/.well-known/opngw/counters";
/// How often a gateway sends its increments.
const INTERVAL: Duration = Duration::from_millis(200);
const TIMEOUT: Duration = Duration::from_secs(1);

/// This gateway's node id, once its node identity is installed.
pub(crate) fn own_id(routing: &Routing) -> Option<String> {
    let key = routing.node_identity().key()?;
    node_id(key.cert.first()?, Role::Gateway)
}

/// Sends this gateway's increments to its regional peers until `stop` changes.
pub async fn run(routing: Arc<Routing>, gateway: Arc<Gateway>, mut stop: watch::Receiver<bool>) {
    let clients = Clients::default();
    // Recorded from the start, so no request is missed while the peers become known; without
    // peers the increments are dropped every tick.
    gateway.limiter().share(true);
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        let deltas = gateway.limiter().take_deltas();
        let peers = own_id(&routing).map_or_else(Vec::new, |own| routing.gateways().peers_of(&own));
        if peers.is_empty() || deltas.is_empty() {
            continue;
        }

        let Some(http) = clients.get(&routing) else {
            continue;
        };
        let body = Bytes::from(ratelimit::encode(&deltas));
        for peer in peers {
            let (http, body) = (Arc::clone(&http), body.clone());
            tokio::spawn(async move {
                let Ok(request) = Request::post(format!("https://{}{PATH}", peer.address()))
                    .header(header::HOST, "opngw-gateway")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(full(body))
                else {
                    return;
                };
                // Best effort: a lost message makes the limits of the region a bit more lenient.
                match tokio::time::timeout(TIMEOUT, http.1.request(request)).await {
                    Ok(Ok(response)) if response.status() == StatusCode::NO_CONTENT => {}
                    Ok(Ok(response)) => {
                        tracing::debug!(peer = peer.id(), status = %response.status(), "counts rejected");
                    }
                    _ => tracing::debug!(peer = peer.id(), "counts not delivered"),
                }
            });
        }
    }
}

fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = code;
    response
}

/// Handles a request of gateway `sender` on the edge listener: only counts of the own region.
pub async fn receive(
    routing: &Routing,
    gateway: &Gateway,
    sender: &str,
    request: Request<Incoming>,
) -> Response<Body> {
    if request.uri().path() != PATH || request.method() != http::Method::POST {
        return status(StatusCode::FORBIDDEN);
    }
    let in_region = own_id(routing).is_some_and(|own| {
        routing
            .gateways()
            .peers_of(&own)
            .iter()
            .any(|p| p.id() == sender)
    });
    if !in_region {
        return status(StatusCode::FORBIDDEN);
    }
    let limit = MAX_DELTAS * 24;
    let Ok(body) = Limited::new(request.into_body(), limit).collect().await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let Some(deltas) = ratelimit::decode(&body.to_bytes()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    gateway.limiter().merge(&deltas);
    status(StatusCode::NO_CONTENT)
}
