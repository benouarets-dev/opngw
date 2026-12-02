//! Deletion of expired operational data (PLAN §8.2, ADR-0038): an hourly job applies every
//! tenant's retention periods; each deletion is recorded in the audit log as evidence.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::store::ConfigStore;

/// How often expired data is deleted.
pub const INTERVAL: Duration = Duration::from_secs(3600);

/// Applies the retention periods every [`INTERVAL`] (first right after the start) until `stop`.
pub async fn run(store: Arc<dyn ConfigStore>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        match store.apply_retention(crate::clock::now()).await {
            Ok(runs) => {
                for run in runs {
                    tracing::info!(
                        tenant = %run.tenant,
                        kind = run.kind,
                        before = run.cutoff,
                        deleted = run.deleted,
                        "expired data deleted"
                    );
                }
            }
            Err(err) => tracing::error!(error = %err, "retention: deletion failed"),
        }
    }
}
