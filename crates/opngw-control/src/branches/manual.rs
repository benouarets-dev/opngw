//! Manual database branches (ADR-0120 addendum 2026-12-06): a branch of one database of an
//! application environment without a preview, made and removed from the console or the CLI.
//!
//! A manual branch is a branch record of the environment `branch-<name>` (which never deploys),
//! made with the machinery of the previews' branches:
//!
//! - SQLite: a new database linked to `branch-<name>`; `copy` is copied by the database node
//!   (`branch_of`), `schema` through the query API, `empty` starts empty ([`super::sqlite_step`]).
//! - PostgreSQL: a new standalone database (ADR-0081) named `<name>` on the runner with the fewest
//!   workloads (`target_id`), filled by an export job on the base and an import job into the
//!   branch; the base's roles exist there as roles without login the branch's roles are members
//!   of, so policies naming them keep applying.
//!
//! The hosting loop drives open branches ([`step`]); removing one deletes its database (SQLite)
//! or its standalone database (PostgreSQL) and the record. Manual branches count against the
//! branched environments of an application ([`super::MAX_BRANCHED_PREVIEWS`]).

use opngw_core::manifest::BranchMode;
use serde_json::json;
use uuid::Uuid;

use super::{PlanError, healthy, job, sqlite_copies, sqlite_step};
use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::store::{DatabaseBranch, PostgresJob, branch_status};

/// Environment prefix of manual branches.
pub const PREFIX: &str = "branch-";
/// Longest wait for a manual SQLite branch.
const SQLITE_TIMEOUT: time::Duration = time::Duration::minutes(10);
/// Longest wait for a manual PostgreSQL branch (dump and restore).
const POSTGRES_TIMEOUT: time::Duration = time::Duration::minutes(60);

/// The environment of the manual branch `name`.
#[must_use]
pub fn environment(name: &str) -> String {
    format!("{PREFIX}{name}")
}

/// Whether an environment is a manual branch's.
#[must_use]
pub fn is_manual(environment: &str) -> bool {
    environment.starts_with(PREFIX)
}

/// The name of a manual branch's environment.
#[must_use]
pub fn name_of(environment: &str) -> Option<&str> {
    environment.strip_prefix(PREFIX)
}

/// Whether `name` can name a manual branch: 1–30 lowercase letters, digits and `-`, starting
/// with a letter (it names the PostgreSQL branch's standalone database too).
#[must_use]
pub fn valid_name(name: &str) -> bool {
    name.len() <= 30 && crate::postgres::valid_name(name)
}

/// The manual branches of a base (`source_id`: a SQLite database id or a PostgreSQL workload id).
///
/// # Errors
///
/// A store failure.
pub async fn of_base(
    state: &AppState,
    application: Uuid,
    source_id: &str,
) -> Result<Vec<DatabaseBranch>, crate::store::StoreError> {
    Ok(state
        .databases
        .app_branches(application)
        .await?
        .into_iter()
        .filter(|b| is_manual(&b.environment) && b.source_id.as_deref() == Some(source_id))
        .collect())
}

/// What a new manual branch is made from.
#[derive(Debug, Clone)]
pub struct Plan {
    pub tenant: Uuid,
    pub application: Uuid,
    /// The base's environment and resource.
    pub base: (String, String),
    /// `sqlite` or `postgres`.
    pub kind: &'static str,
    /// The base's SQLite database id or PostgreSQL workload id.
    pub source_id: String,
    pub name: String,
    pub mode: BranchMode,
}

/// Checks a new manual branch: its name, the quota, a free name and (SQLite `copy`) the database
/// nodes.
///
/// # Errors
///
/// [`PlanError::Unsupported`] for an invalid name or old nodes, [`PlanError::Taken`],
/// [`PlanError::Quota`].
pub async fn check(state: &AppState, plan: &Plan) -> Result<(), PlanError> {
    if !valid_name(&plan.name) {
        return Err(PlanError::Unsupported(
            "a branch name has 1–30 lowercase letters, digits and hyphens, starts with a letter \
             and is not postgres, template0, template1 or opngw…"
                .into(),
        ));
    }
    if is_manual(&plan.base.0) {
        return Err(PlanError::Unsupported(
            "a manual branch cannot be branched; branch its base".into(),
        ));
    }
    let env = environment(&plan.name);
    let existing = state.databases.app_branches(plan.application).await?;
    if existing.iter().any(|b| b.environment == env) {
        return Err(PlanError::Taken);
    }
    if state
        .databases
        .branched_environments(plan.application, &env)
        .await?
        >= super::MAX_BRANCHED_PREVIEWS
    {
        return Err(PlanError::Quota);
    }
    if plan.kind == "sqlite" && plan.mode == BranchMode::Copy {
        sqlite_copies(state).await?;
    }
    Ok(())
}

/// Records a manual branch (`target`: the PostgreSQL branch's standalone database id).
///
/// # Errors
///
/// A store failure.
pub async fn record(
    state: &AppState,
    plan: &Plan,
    target: Option<Uuid>,
    audit: AuditEntry,
) -> Result<DatabaseBranch, crate::store::StoreError> {
    let now = crate::clock::now();
    let ready = plan.mode == BranchMode::Empty && plan.kind == "sqlite";
    let branch = DatabaseBranch {
        application_id: plan.application,
        tenant_id: plan.tenant,
        environment: environment(&plan.name),
        resource: plan.base.1.clone(),
        kind: plan.kind.to_owned(),
        mode: plan.mode,
        source_environment: plan.base.0.clone(),
        source_id: Some(plan.source_id.clone()),
        target_id: target.map(|t| t.to_string()),
        cursor: None,
        status: if ready {
            branch_status::READY
        } else {
            branch_status::PENDING
        }
        .to_owned(),
        message: None,
        export_job: None,
        import_job: None,
        drop_job: None,
        bytes: None,
        created_at: now,
        branched_at: ready.then_some(now),
        updated_at: now,
    };
    let mut made = state
        .databases
        .plan_branches(std::slice::from_ref(&branch), audit)
        .await?;
    Ok(made.pop().unwrap_or(branch))
}

/// The SQLite database of a manual branch, once linked.
///
/// # Errors
///
/// A store failure.
pub async fn sqlite_database(
    state: &AppState,
    b: &DatabaseBranch,
) -> Result<Option<Uuid>, crate::store::StoreError> {
    Ok(state
        .databases
        .app_database(b.application_id, &b.environment, &b.resource)
        .await?
        .map(|d| d.database_id))
}

/// The standalone database of a manual PostgreSQL branch.
///
/// # Errors
///
/// A store failure.
pub async fn postgres_instance(
    state: &AppState,
    b: &DatabaseBranch,
) -> Result<Option<crate::store::PostgresInstance>, crate::store::StoreError> {
    let Some(target) = b.target_id.as_deref().and_then(|t| t.parse::<Uuid>().ok()) else {
        return Ok(None);
    };
    Ok(state
        .databases
        .postgres_instances(b.tenant_id)
        .await?
        .into_iter()
        .find(|i| i.id == target))
}

/// Drives every open manual branch one step (the hosting loop, every tick).
pub async fn step(state: &AppState, now: time::OffsetDateTime) {
    let open = match state.databases.open_branches().await {
        Ok(open) => open,
        Err(error) => {
            tracing::error!(error = %error, "cannot list open database branches");
            return;
        }
    };
    for mut b in open.into_iter().filter(|b| is_manual(&b.environment)) {
        let before = b.clone();
        let limit = if b.kind == "postgres" {
            POSTGRES_TIMEOUT
        } else {
            SQLITE_TIMEOUT
        };
        let outcome = if now - b.created_at > limit {
            Err(format!(
                "not ready within {} minutes{}",
                limit.whole_minutes(),
                b.message
                    .as_deref()
                    .map_or_else(String::new, |m| format!(" ({m})"))
            ))
        } else if b.kind == "postgres" {
            postgres_step(state, &mut b).await
        } else {
            sqlite_step(state, &mut b).await
        };
        if let Err(message) = outcome {
            branch_status::FAILED.clone_into(&mut b.status);
            b.message = Some(message);
        }
        if b != before
            && let Err(error) = state.databases.update_branch(&b).await
        {
            tracing::error!(error = %error, "cannot store a database branch");
        }
    }
}

fn audit(b: &DatabaseBranch, action: &'static str, after: serde_json::Value) -> AuditEntry {
    AuditEntry::new(None, action, format!("application:{}", b.application_id))
        .tenant(b.tenant_id)
        .before(json!({ "reason": "manual database branch (ADR-0120 addendum)" }))
        .after(after)
}

/// The base instance of a PostgreSQL branch, from the manifest its environment runs.
async fn base_instance(
    state: &AppState,
    b: &DatabaseBranch,
) -> Result<crate::postgres::Instance, String> {
    let app = state
        .applications
        .application(b.tenant_id, b.application_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the application is gone")?;
    let live = state
        .hosting
        .live_app_deployment(b.application_id, &b.source_environment)
        .await
        .map_err(|e| e.to_string())?;
    let text = live.map_or(app.manifest, |l| l.manifest);
    let manifest = opngw_core::manifest::parse(&text)
        .map_err(|_| "the base's manifest is not valid for this opngw".to_owned())?;
    crate::postgres::environment_instance(
        b.application_id,
        &manifest,
        &b.source_environment,
        &b.resource,
    )
    .filter(|i| Some(i.workload_id.as_str()) == b.source_id.as_deref())
    .ok_or_else(|| "the base environment has no such PostgreSQL instance".to_owned())
}

/// One step of a manual PostgreSQL branch: wait for its standalone database to run, export the
/// base, copy the dump, import it with the base's roles, ready once the import succeeded.
async fn postgres_step(state: &AppState, b: &mut DatabaseBranch) -> Result<(), String> {
    let instance = postgres_instance(state, b)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the branch's database is gone")?;
    let branch = crate::postgres::standalone_instance(&instance);
    if let Some(import) = b.import_job {
        let job = job(state, b.tenant_id, import).await?;
        match job.status.as_str() {
            "succeeded" => {
                branch_status::READY.clone_into(&mut b.status);
                b.message = None;
            }
            "failed" => {
                return Err(format!(
                    "the import failed: {}",
                    job.message.as_deref().unwrap_or("no message")
                ));
            }
            _ => b.message = Some("importing into the branch".into()),
        }
        return Ok(());
    }
    if let Some(export) = b.export_job {
        let job = job(state, b.tenant_id, export).await?;
        match job.status.as_str() {
            "succeeded" => return import(state, b, &branch, &job).await,
            "failed" => {
                return Err(format!(
                    "the export of the base failed: {}",
                    job.message.as_deref().unwrap_or("no message")
                ));
            }
            _ => b.message = Some("exporting the base".into()),
        }
        return Ok(());
    }
    let containers = state
        .runners
        .standalone_containers(b.tenant_id)
        .await
        .map_err(|e| e.to_string())?;
    if !healthy(&containers, &branch.workload_id, None) {
        b.message = Some("starting the branch's database".into());
        return Ok(());
    }
    if b.mode == BranchMode::Empty {
        branch_status::READY.clone_into(&mut b.status);
        b.message = None;
        b.branched_at = Some(crate::clock::now());
        return Ok(());
    }
    let base = base_instance(state, b).await?;
    let running = state
        .runners
        .application_containers(b.application_id)
        .await
        .map_err(|e| e.to_string())?;
    if !healthy(&running, &base.workload_id, None) {
        b.message = Some(format!(
            "waiting for the PostgreSQL instance of {} to run",
            b.source_environment
        ));
        return Ok(());
    }
    export(state, b, &base).await
}

/// Queues the export of the base (`copy` or `schema`).
async fn export(
    state: &AppState,
    b: &mut DatabaseBranch,
    base: &crate::postgres::Instance,
) -> Result<(), String> {
    let job = PostgresJob {
        id: Uuid::new_v4(),
        tenant_id: b.tenant_id,
        workload_id: base.workload_id.clone(),
        application: Some((
            b.application_id,
            b.source_environment.clone(),
            b.resource.clone(),
        )),
        kind: "export".into(),
        format: "custom".into(),
        status: "pending".into(),
        script: crate::postgres::branch_export_script(base, b.mode),
        bytes: None,
        file_name: None,
        message: None,
        node_id: None,
        requested_by: None,
        created_at: crate::clock::now(),
        started_at: None,
        finished_at: None,
        expires_at: None,
        file_removed: false,
    };
    let entry = audit(
        b,
        "application.postgres.export",
        json!({ "environment": b.source_environment, "resource": b.resource, "job": job.id,
                "branch": name_of(&b.environment), "mode": b.mode.as_str() }),
    );
    match state.databases.create_postgres_job(&job, entry).await {
        Ok(()) => {
            branch_status::COPYING.clone_into(&mut b.status);
            b.export_job = Some(job.id);
            b.message = Some("exporting the base".into());
            state.runner_hub.notify();
        }
        // The base has another export or import running; the next step tries again.
        Err(crate::store::StoreError::Conflict) => {
            b.message = Some("waiting for another job of the base instance".into());
        }
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}

/// Copies a finished export to the branch's imports and queues the import with the base's roles.
async fn import(
    state: &AppState,
    b: &mut DatabaseBranch,
    branch: &crate::postgres::Instance,
    export: &PostgresJob,
) -> Result<(), String> {
    let base = base_instance(state, b).await?;
    let id = super::copy_export(state, export, &branch.workload_id).await?;
    let (owner, app) = base.roles();
    let job = PostgresJob {
        id,
        tenant_id: b.tenant_id,
        workload_id: branch.workload_id.clone(),
        application: None,
        kind: "import".into(),
        format: "custom".into(),
        status: "pending".into(),
        script: crate::postgres::branch_import_script(branch, "custom", (&owner, &app)),
        bytes: export.bytes,
        file_name: Some(format!("branch of {}", b.source_environment)),
        message: None,
        node_id: None,
        requested_by: None,
        created_at: crate::clock::now(),
        started_at: None,
        finished_at: None,
        expires_at: None,
        file_removed: false,
    };
    let entry = audit(
        b,
        "postgres.import",
        json!({ "instance": branch.workload_id, "job": id, "from": b.source_environment,
                "branch": name_of(&b.environment) }),
    );
    state
        .databases
        .create_postgres_job(&job, entry)
        .await
        .map_err(|e| e.to_string())?;
    state.runner_hub.notify();
    b.import_job = Some(id);
    b.bytes = export.bytes;
    b.branched_at = export.started_at.or(Some(export.created_at));
    b.message = Some("importing into the branch".into());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_environments() {
        assert_eq!(environment("feature-x"), "branch-feature-x");
        assert!(is_manual("branch-feature-x"));
        assert!(!is_manual("production-pr-3"));
        assert_eq!(name_of("branch-a"), Some("a"));
        assert!(valid_name("feature-x"));
        assert!(!valid_name("Feature"));
        assert!(!valid_name("opngw-x"));
        assert!(!valid_name(&"a".repeat(31)));
        assert!(!valid_name("x-"));
    }
}
