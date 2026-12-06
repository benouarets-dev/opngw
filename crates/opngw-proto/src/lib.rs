//! gRPC/Protobuf definitions between control plane and nodes (sync API, PLAN §3.5;
//! runner API, ADR-0053; storage API, ADR-0061; database API, ADR-0065; mail API, ADR-0111).

/// `opngw.sync.v1`.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod sync {
    tonic::include_proto!("opngw.sync.v1");
}

/// `opngw.runner.v1`.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod runner {
    tonic::include_proto!("opngw.runner.v1");
}

/// `opngw.storage.v1`.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod storage {
    tonic::include_proto!("opngw.storage.v1");
}

/// `opngw.database.v1`.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod database {
    tonic::include_proto!("opngw.database.v1");
}

/// `opngw.mail.v1`.
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod mail {
    tonic::include_proto!("opngw.mail.v1");
}

/// `opngw.media.v1` (media nodes, ADR-0155).
#[allow(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::all
)]
pub mod media {
    tonic::include_proto!("opngw.media.v1");
}
