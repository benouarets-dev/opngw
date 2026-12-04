//! Database branches of preview environments (ADR-0120).
//!
//! A preview's first deployment plans a branch per SQLite database and PostgreSQL instance from
//! the base environment's database at that moment ([`plan`]). The deployment then waits in
//! `pending` until its branches are ready ([`gate`]), so the release step runs the pull request's
//! migrations on the branched schema:
//!
//! - SQLite `copy`: the database node copies the base's file before it opens the branch
//!   (`HostedDatabase.branch_of`); ready once the branch answers.
//! - SQLite `schema`: the control plane copies the base's schema and migration history through
//!   the query API.
//! - PostgreSQL: the branch's instance starts alone; an export job on the base instance, the dump
//!   copied to the branch's prefix of the backup bucket, an import job into the branch.
//!
//! Removing a preview drops PostgreSQL branches first ([`start_removal`]); [`maintain`] removes
//! the environment once the drop jobs finished and the branch instance's backups afterwards.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use opngw_core::manifest::{BranchMode, MIGRATION_TABLES, Manifest, ResourceKind};
use opngw_core::workload::Workload;
use opngw_database::backup::ObjectStore as _;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::store::{AppDeployment, ContainerState, DatabaseBranch, PostgresJob, branch_status};

/// Most previews of one application with database branches at a time.
pub const MAX_BRANCHED_PREVIEWS: u64 = 10;
/// The first agent release whose database node copies a branch (`branch_of`).
pub const BRANCH_DATABASE_NODE: &str = "0.1.6";
/// Longest wait for the SQLite branches of a deployment.
const SQLITE_TIMEOUT: Duration = Duration::from_mins(10);
/// Longest wait for the PostgreSQL branches of a deployment (dump and restore).
const POSTGRES_TIMEOUT: Duration = Duration::from_mins(60);
/// Longest wait for the drop jobs of a removed preview before its workloads go anyway.
const DROP_TIMEOUT: Duration = Duration::from_mins(10);
/// After the environment went, its instance's last uploads are waited for this long before its
/// backups are deleted.
const BACKUPS_GRACE: Duration = Duration::from_mins(2);
/// Marks PostgreSQL branches whose environment is gone and whose backups go next.
const RETIRED: &str = "the preview is removed; its instance's backups are deleted next";
/// Longest answer of the database node read for a schema copy.
const MAX_ANSWER: usize = 48 << 20;
/// Longest wait for one call of the query API.
const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Most statements of one batch of the query API.
const BATCH: usize = 100;

/// Why a preview cannot get its branches.
#[derive(Debug)]
pub enum PlanError {
    /// [`MAX_BRANCHED_PREVIEWS`] reached.
    Quota,
    /// The preview is being removed.
    Removing,
    /// Not possible in this installation (old database nodes).
    Unsupported(String),
    Internal(String),
}

impl<E: std::fmt::Display> From<E> for PlanError {
    fn from(error: E) -> Self {
        Self::Internal(error.to_string())
    }
}

/// Plans the branches of a preview from its base environment, as of now (ADR-0120): one per
/// SQLite database and PostgreSQL instance of `manifest`. Existing branches are kept; failed ones
/// are tried again. Returns the preview's branches.
///
/// # Errors
///
/// See [`PlanError`].
pub async fn plan(
    state: &AppState,
    (tenant, application): (Uuid, Uuid),
    manifest: &Manifest,
    (base, preview): (&str, &str),
    audit: AuditEntry,
) -> Result<Vec<DatabaseBranch>, PlanError> {
    let wanted: Vec<(&String, ResourceKind, BranchMode)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| spec.branch_mode().map(|mode| (name, spec.kind, mode)))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let existing: Vec<DatabaseBranch> = state
        .databases
        .app_branches(application)
        .await?
        .into_iter()
        .filter(|b| b.environment == preview)
        .collect();
    if existing.iter().any(|b| b.status == branch_status::REMOVING) {
        return Err(PlanError::Removing);
    }
    if existing.is_empty()
        && state
            .databases
            .branched_environments(application, preview)
            .await?
            >= MAX_BRANCHED_PREVIEWS
    {
        return Err(PlanError::Quota);
    }
    let copies_sqlite = wanted.iter().any(|(name, kind, mode)| {
        *kind == ResourceKind::Sqlite
            && *mode == BranchMode::Copy
            && !existing.iter().any(|b| &b.resource == *name)
    });
    if copies_sqlite {
        let nodes = state.config.nodes().await?;
        if let Some(old) = nodes.iter().find(|n| {
            n.role == opngw_core::NodeRole::Database
                && n.approved
                && !crate::hosting::version_at_least(
                    n.software_version.as_deref(),
                    BRANCH_DATABASE_NODE,
                )
        }) {
            return Err(PlanError::Unsupported(format!(
                "the database node {} runs agent {}; copies of SQLite databases need agent \
                 {BRANCH_DATABASE_NODE} or later (branch: schema works)",
                old.name,
                old.software_version.as_deref().unwrap_or("unknown")
            )));
        }
    }
    let now = crate::clock::now();
    let mut planned = Vec::new();
    for (resource, kind, mode) in wanted {
        let (kind, source_id) = if kind == ResourceKind::Sqlite {
            let source = state
                .databases
                .app_database(application, base, resource)
                .await?
                .map(|d| d.database_id.to_string());
            ("sqlite", source)
        } else {
            let source = crate::hosting::workload_id(application, base, resource);
            ("postgres", Some(source))
        };
        let (status, message) = match (&source_id, mode) {
            (None, _) => (
                branch_status::READY,
                Some(format!(
                    "the {base} environment has no database yet; the branch starts empty"
                )),
            ),
            (Some(_), BranchMode::Empty) => (branch_status::READY, None),
            _ => (branch_status::PENDING, None),
        };
        planned.push(DatabaseBranch {
            application_id: application,
            tenant_id: tenant,
            environment: preview.to_owned(),
            resource: resource.clone(),
            kind: kind.to_owned(),
            mode,
            source_environment: base.to_owned(),
            source_id,
            status: status.to_owned(),
            message,
            export_job: None,
            import_job: None,
            drop_job: None,
            bytes: None,
            created_at: now,
            branched_at: (status == branch_status::READY).then_some(now),
            updated_at: now,
        });
    }
    Ok(state.databases.plan_branches(&planned, audit).await?)
}

/// Whether a preview's deployment may continue past `pending`.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// No branches, or all of them ready.
    Open,
    /// Branches are being made.
    Wait,
    /// A branch failed; the deployment fails with this reason.
    Failed(String),
}

/// Drives the branches of a deployment's environment one step and says whether the deployment
/// may go on (ADR-0120). `elapsed` is the time the deployment has been `pending`.
///
/// # Errors
///
/// A store failure.
pub async fn gate(
    state: &AppState,
    d: &AppDeployment,
    elapsed: time::Duration,
) -> Result<Gate, String> {
    let mut branches: Vec<DatabaseBranch> = state
        .databases
        .app_branches(d.application_id)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|b| b.environment == d.environment)
        .collect();
    if branches.iter().all(DatabaseBranch::ready) {
        return Ok(Gate::Open);
    }
    if branches.iter().any(|b| b.status == branch_status::REMOVING) {
        return Ok(Gate::Failed("the preview is being removed".into()));
    }
    if let Some(failed) = branches.iter().find(|b| b.status == branch_status::FAILED) {
        return Ok(Gate::Failed(failure(failed)));
    }
    let postgres = branches.iter().any(|b| b.kind == "postgres" && !b.ready());
    let limit = if postgres {
        POSTGRES_TIMEOUT
    } else {
        SQLITE_TIMEOUT
    };
    if elapsed > time::Duration::try_from(limit).unwrap_or(time::Duration::MAX) {
        for b in branches.iter_mut().filter(|b| !b.ready()) {
            branch_status::FAILED.clone_into(&mut b.status);
            b.message = Some(format!(
                "not ready within {} minutes{}",
                limit.as_secs() / 60,
                b.message
                    .as_deref()
                    .map_or_else(String::new, |m| format!(" ({m})"))
            ));
            state
                .databases
                .update_branch(b)
                .await
                .map_err(|e| e.to_string())?;
        }
        let first = branches.iter().find(|b| !b.ready()).map(failure);
        return Ok(Gate::Failed(first.unwrap_or_default()));
    }
    let containers = if postgres {
        state
            .runners
            .application_containers(d.application_id)
            .await
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    for b in branches.iter_mut().filter(|b| !b.ready()) {
        let before = (b.status.clone(), b.message.clone());
        let step = if b.kind == "sqlite" {
            sqlite_step(state, b).await
        } else {
            postgres_step(state, d, b, &containers).await
        };
        if let Err(message) = step {
            branch_status::FAILED.clone_into(&mut b.status);
            b.message = Some(message);
        }
        if (b.status.clone(), b.message.clone()) != before {
            state
                .databases
                .update_branch(b)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some(failed) = branches.iter().find(|b| b.status == branch_status::FAILED) {
        return Ok(Gate::Failed(failure(failed)));
    }
    Ok(if branches.iter().all(DatabaseBranch::ready) {
        Gate::Open
    } else {
        Gate::Wait
    })
}

fn failure(b: &DatabaseBranch) -> String {
    format!(
        "database branch of {}: {}",
        b.resource,
        b.message.as_deref().unwrap_or("failed")
    )
}

// ---------------------------------------------------------------------------------------------
// SQLite

/// One step of a SQLite branch: `copy` is ready once the node serves it (it copies before it
/// opens); `schema` copies the base's schema and migration history once both answer.
async fn sqlite_step(state: &AppState, b: &mut DatabaseBranch) -> Result<(), String> {
    let Some(branch) = state
        .databases
        .app_database(b.application_id, &b.environment, &b.resource)
        .await
        .map_err(|e| e.to_string())?
    else {
        // Created with the deployment's resources; not there yet.
        return Ok(());
    };
    let branch = branch.database_id;
    let probe = json!({ "sql": "SELECT count(*) FROM sqlite_schema" });
    if query(state, branch, &probe).await.is_err() {
        b.message = Some("waiting for the database node".into());
        return Ok(());
    }
    if b.mode == BranchMode::Schema {
        let base = b
            .source_id
            .as_deref()
            .and_then(|s| s.parse::<Uuid>().ok())
            .ok_or("the branch has no base database")?;
        if b.status == branch_status::COPYING {
            return Err(
                "an earlier schema copy was interrupted; close and reopen the preview".into(),
            );
        }
        branch_status::COPYING.clone_into(&mut b.status);
        state
            .databases
            .update_branch(b)
            .await
            .map_err(|e| e.to_string())?;
        let statements = schema_statements(state, base).await?;
        for chunk in statements.chunks(BATCH) {
            query(state, branch, &json!({ "batch": chunk }))
                .await
                .map_err(|e| format!("copying the schema: {e}"))?;
        }
    }
    branch_status::READY.clone_into(&mut b.status);
    b.message = None;
    b.branched_at = Some(crate::clock::now());
    Ok(())
}

/// The statements that make the base's schema and migration history in an empty database:
/// tables, indexes, views and triggers in creation order (shadow tables of virtual tables are
/// made by their virtual table), then the rows of migration history tables.
async fn schema_statements(state: &AppState, base: Uuid) -> Result<Vec<Value>, String> {
    let answer = query(
        state,
        base,
        &json!({ "sql": "SELECT type, name, sql FROM sqlite_schema \
                 WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid" }),
    )
    .await
    .map_err(|e| format!("reading the base's schema: {e}"))?;
    let rows = answer["results"][0]["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let entries: Vec<(String, String, String)> = rows
        .iter()
        .filter_map(|r| {
            Some((
                r[0].as_str()?.to_owned(),
                r[1].as_str()?.to_owned(),
                r[2].as_str()?.to_owned(),
            ))
        })
        .collect();
    Ok(ordered_schema(&entries)
        .into_iter()
        .map(|sql| json!({ "sql": sql }))
        .chain(migration_rows(state, base, &entries).await?)
        .collect())
}

/// The `sql` of schema entries `(type, name, sql)` in the order they can be made.
fn ordered_schema(entries: &[(String, String, String)]) -> Vec<String> {
    let virtual_tables: Vec<&str> = entries
        .iter()
        .filter(|(kind, _, sql)| {
            kind == "table"
                && sql
                    .trim_start()
                    .to_ascii_uppercase()
                    .starts_with("CREATE VIRTUAL")
        })
        .map(|(_, name, _)| name.as_str())
        .collect();
    let shadow = |name: &str| {
        virtual_tables
            .iter()
            .any(|v| *v != name && name.starts_with(&format!("{v}_")))
    };
    ["table", "index", "view", "trigger"]
        .iter()
        .flat_map(|wanted| {
            entries
                .iter()
                .filter(move |(kind, name, _)| kind == wanted && !shadow(name))
                .map(|(_, _, sql)| sql.clone())
        })
        .collect()
}

/// One `INSERT … SELECT … FROM json_each(?)` per migration history table of the base that has
/// rows.
async fn migration_rows(
    state: &AppState,
    base: Uuid,
    entries: &[(String, String, String)],
) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (_, table, _) in entries
        .iter()
        .filter(|(kind, name, _)| kind == "table" && MIGRATION_TABLES.contains(&name.as_str()))
    {
        let answer = query(
            state,
            base,
            &json!({ "sql": format!("SELECT * FROM {}", quoted(table)) }),
        )
        .await
        .map_err(|e| format!("reading {table}: {e}"))?;
        let result = &answer["results"][0];
        let columns: Vec<String> = result["columns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_owned))
            .collect();
        let rows = result["rows"].as_array().cloned().unwrap_or_default();
        if columns.is_empty() || rows.is_empty() {
            continue;
        }
        out.push(insert_rows(table, &columns, &rows));
    }
    Ok(out)
}

/// `INSERT INTO "t" ("a", "b") SELECT value ->> 0, value ->> 1 FROM json_each(?1)` with the rows
/// as one JSON array parameter.
fn insert_rows(table: &str, columns: &[String], rows: &[Value]) -> Value {
    let names: Vec<String> = columns.iter().map(|c| quoted(c)).collect();
    let values: Vec<String> = (0..columns.len())
        .map(|i| format!("value ->> {i}"))
        .collect();
    json!({
        "sql": format!(
            "INSERT INTO {} ({}) SELECT {} FROM json_each(?1)",
            quoted(table),
            names.join(", "),
            values.join(", ")
        ),
        "params": [Value::Array(rows.to_vec()).to_string()],
    })
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Calls the query API of a database with the control plane's editor token (ADR-0083).
async fn query(state: &AppState, database: Uuid, body: &Value) -> Result<Value, String> {
    let address = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
        .map(|b| b.database.clone())
        .ok_or("the database node is not configured ([hosting.bindings])")?;
    let vault = state.vault.as_ref().ok_or("the vault is not configured")?;
    let token = crate::storage::editor_token(state.storage.as_ref(), vault, database).await?;
    let request = hyper::Request::post(format!("http://{address}/v1/databases/{database}/query"))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| e.to_string())?;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let response = tokio::time::timeout(QUERY_TIMEOUT, client.request(request))
        .await
        .map_err(|_| "the database node did not answer in time".to_owned())?
        .map_err(|e| format!("the database node is not reachable: {e}"))?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| "the answer is too large".to_owned())?
        .to_bytes();
    let answer: Value =
        serde_json::from_slice(&bytes).map_err(|_| "the database node answered no JSON")?;
    if status.is_success() {
        Ok(answer)
    } else {
        Err(format!(
            "{status}: {}",
            answer["error"]["message"].as_str().unwrap_or_default()
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// PostgreSQL

/// Whether a workload has a healthy container (on `node`, when given).
fn healthy(containers: &[ContainerState], workload: &str, node: Option<Uuid>) -> bool {
    containers.iter().any(|c| {
        c.workload_id == workload && c.state == "healthy" && node.is_none_or(|n| c.node_id == n)
    })
}

/// One step of a PostgreSQL branch: start the branch's instance, export the base once both run,
/// copy the dump to the branch's prefix, import it, ready once the import succeeded.
async fn postgres_step(
    state: &AppState,
    d: &AppDeployment,
    b: &mut DatabaseBranch,
    containers: &[ContainerState],
) -> Result<(), String> {
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| "the deployed manifest is not valid for this opngw".to_owned())?;
    let branch = crate::postgres::environment_instance(
        d.application_id,
        &manifest,
        &d.environment,
        &b.resource,
    )
    .ok_or("the deployment has no PostgreSQL instance for the branch")?;
    let instance: Workload = d
        .services
        .iter()
        .find(|w| w.id == branch.workload_id)
        .cloned()
        .ok_or("the deployment has no PostgreSQL instance for the branch")?;
    if b.status == branch_status::PENDING {
        start_instance(state, d, &instance).await?;
        branch_status::COPYING.clone_into(&mut b.status);
        b.message = Some("starting the branch's instance".into());
        return Ok(());
    }
    if let Some(import) = b.import_job {
        let job = job(state, d.tenant_id, import).await?;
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
        let job = job(state, d.tenant_id, export).await?;
        match job.status.as_str() {
            "succeeded" => return import(state, d, b, &branch, &job).await,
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
    if !healthy(containers, &instance.id, Some(d.node_id)) {
        start_instance(state, d, &instance).await?;
        b.message = Some("starting the branch's instance".into());
        return Ok(());
    }
    let source = b
        .source_id
        .clone()
        .ok_or("the branch has no base instance")?;
    if !healthy(containers, &source, None) {
        let live = state
            .hosting
            .live_app_deployment(d.application_id, &b.source_environment)
            .await
            .map_err(|e| e.to_string())?;
        if live.is_some_and(|l| l.services.iter().any(|w| w.id == source)) {
            b.message = Some(format!(
                "waiting for the PostgreSQL instance of {} to run",
                b.source_environment
            ));
        } else {
            branch_status::READY.clone_into(&mut b.status);
            b.message = Some(format!(
                "the {} environment runs no PostgreSQL instance; the branch starts empty",
                b.source_environment
            ));
            b.branched_at = Some(crate::clock::now());
        }
        return Ok(());
    }
    export(state, d, b, &source).await
}

/// Assigns the branch's instance to the deployment's runner (with what runs there already), so
/// it runs before the release step.
async fn start_instance(
    state: &AppState,
    d: &AppDeployment,
    instance: &Workload,
) -> Result<(), String> {
    if state
        .runners
        .assigned_workload(d.node_id, &instance.id)
        .await
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Ok(());
    }
    let live = state
        .hosting
        .live_app_deployment(d.application_id, &d.environment)
        .await
        .map_err(|e| e.to_string())?;
    let mut workloads: Vec<Workload> = live
        .filter(|l| l.node_id == d.node_id)
        .map_or_else(Vec::new, |l| l.services);
    workloads.retain(|w| w.id != instance.id);
    workloads.push(instance.clone());
    // Every PostgreSQL branch instance of the deployment at once.
    for w in d.services.iter().filter(|w| w.postgres_backup) {
        if !workloads.iter().any(|x| x.id == w.id) {
            workloads.push(w.clone());
        }
    }
    state
        .runners
        .assign(
            d.node_id,
            d.tenant_id,
            d.application_id,
            &d.environment,
            &workloads,
        )
        .await
        .map_err(|e| e.to_string())?;
    state.runner_hub.notify();
    Ok(())
}

async fn job(state: &AppState, tenant: Uuid, id: Uuid) -> Result<PostgresJob, String> {
    state
        .databases
        .postgres_job(tenant, id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("the job {id} is gone"))
}

fn job_audit(d: &AppDeployment, action: &'static str, after: Value) -> AuditEntry {
    AuditEntry::new(None, action, format!("application:{}", d.application_id))
        .tenant(d.tenant_id)
        .before(json!({ "reason": "database branch (ADR-0120)" }))
        .after(after)
}

/// Queues the export of the base instance (`copy` or `schema`).
async fn export(
    state: &AppState,
    d: &AppDeployment,
    b: &mut DatabaseBranch,
    source: &str,
) -> Result<(), String> {
    let app = state
        .applications
        .application(d.tenant_id, d.application_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the application is gone")?;
    // The base runs its live version's manifest.
    let live = state
        .hosting
        .live_app_deployment(d.application_id, &b.source_environment)
        .await
        .map_err(|e| e.to_string())?;
    let text = live.map_or(app.manifest, |l| l.manifest);
    let manifest = opngw_core::manifest::parse(&text)
        .map_err(|_| "the base's manifest is not valid for this opngw".to_owned())?;
    let base = crate::postgres::environment_instance(
        d.application_id,
        &manifest,
        &b.source_environment,
        &b.resource,
    )
    .filter(|i| i.workload_id == source)
    .ok_or("the base environment has no such PostgreSQL instance")?;
    let job = PostgresJob {
        id: Uuid::new_v4(),
        tenant_id: d.tenant_id,
        workload_id: base.workload_id.clone(),
        application: Some((
            d.application_id,
            b.source_environment.clone(),
            b.resource.clone(),
        )),
        kind: "export".into(),
        format: "custom".into(),
        status: "pending".into(),
        script: crate::postgres::branch_export_script(&base, b.mode),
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
    let entry = job_audit(
        d,
        "application.postgres.export",
        json!({ "environment": b.source_environment, "resource": b.resource, "job": job.id,
                "branch": d.environment, "mode": b.mode.as_str() }),
    );
    match state.databases.create_postgres_job(&job, entry).await {
        Ok(()) => {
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

/// Copies a finished export to the branch's prefix and queues its import.
async fn import(
    state: &AppState,
    d: &AppDeployment,
    b: &mut DatabaseBranch,
    branch: &crate::postgres::Instance,
    export: &PostgresJob,
) -> Result<(), String> {
    let bucket = crate::postgres::bucket(state)
        .await?
        .ok_or("no PostgreSQL backup bucket is configured ([hosting] backup_endpoint)")?;
    let id = Uuid::new_v4();
    let target = format!("postgres/{}/imports/{id}", branch.workload_id);
    // The control plane's writable directory (its root file system is read-only).
    let dir = state.transfer_dir.join(format!("branch-{id}"));
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| e.to_string())?;
    let file = dir.join("dump");
    let copied = async {
        if !bucket.get_to_file(&export.key(), &file).await? {
            return Err("the export's file is gone".to_owned());
        }
        bucket.put_file(&target, &file).await
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    copied?;
    // The export is no user's file: removed at once.
    if bucket.delete(vec![export.key()]).await.is_ok() {
        let _ = state.databases.postgres_file_removed(export.id).await;
    }
    let job = PostgresJob {
        id,
        tenant_id: d.tenant_id,
        workload_id: branch.workload_id.clone(),
        application: Some((d.application_id, d.environment.clone(), b.resource.clone())),
        kind: "import".into(),
        format: "custom".into(),
        status: "pending".into(),
        script: crate::postgres::import_script(branch, "custom"),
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
    let entry = job_audit(
        d,
        "application.postgres.import",
        json!({ "environment": d.environment, "resource": b.resource, "job": id,
                "from": b.source_environment }),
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

// ---------------------------------------------------------------------------------------------
// Removal

/// Starts removing a preview's branches (ADR-0120): queues the drop of every PostgreSQL branch
/// whose instance still runs. Returns `true` when the environment must wait for those drops
/// ([`maintain`] removes it then); `false` when it can go now.
///
/// # Errors
///
/// A store failure.
pub async fn start_removal(
    state: &AppState,
    (tenant, application): (Uuid, Uuid),
    environment: &str,
) -> Result<bool, String> {
    let branches: Vec<DatabaseBranch> = state
        .databases
        .app_branches(application)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|b| b.environment == environment && b.kind == "postgres")
        .collect();
    if branches.is_empty() {
        return Ok(false);
    }
    if branches.iter().any(|b| b.status == branch_status::REMOVING) {
        return Ok(true);
    }
    let containers = state
        .runners
        .application_containers(application)
        .await
        .map_err(|e| e.to_string())?;
    let mut waiting = false;
    for mut b in branches {
        let workload = crate::hosting::workload_id(application, environment, &b.resource);
        branch_status::REMOVING.clone_into(&mut b.status);
        b.message = Some("dropping the branch".into());
        if healthy(&containers, &workload, None) {
            b.drop_job = queue_drop(state, tenant, &b, &workload).await?;
            waiting = true;
        } else {
            b.message = Some(RETIRED.into());
        }
        state
            .databases
            .update_branch(&b)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(waiting)
}

/// Queues the drop job of a branch; none while the instance runs another job (tried again by
/// [`maintain`]).
async fn queue_drop(
    state: &AppState,
    tenant: Uuid,
    b: &DatabaseBranch,
    workload: &str,
) -> Result<Option<Uuid>, String> {
    let deployment = state
        .hosting
        .live_app_deployment(b.application_id, &b.environment)
        .await
        .map_err(|e| e.to_string())?;
    let app = state
        .applications
        .application(tenant, b.application_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the application is gone")?;
    let text = deployment.map_or(app.manifest, |d| d.manifest);
    let manifest = opngw_core::manifest::parse(&text)
        .map_err(|_| "the preview's manifest is not valid for this opngw".to_owned())?;
    let Some(instance) = crate::postgres::environment_instance(
        b.application_id,
        &manifest,
        &b.environment,
        &b.resource,
    )
    .filter(|i| i.workload_id == workload) else {
        return Ok(None);
    };
    let job = PostgresJob {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        workload_id: workload.to_owned(),
        application: Some((b.application_id, b.environment.clone(), b.resource.clone())),
        kind: "drop".into(),
        format: "sql".into(),
        status: "pending".into(),
        script: crate::postgres::drop_script(&instance),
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
    let entry = AuditEntry::new(
        None,
        "application.database.unbranch",
        format!("application:{}", b.application_id),
    )
    .tenant(tenant)
    .after(json!({ "environment": b.environment, "resource": b.resource, "job": job.id }));
    match state.databases.create_postgres_job(&job, entry).await {
        Ok(()) => {
            state.runner_hub.notify();
            Ok(Some(job.id))
        }
        Err(crate::store::StoreError::Conflict) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Removes an environment for good: its deployments, workloads, secrets and preview record
/// (ADR-0100) and its databases (ADR-0120).
///
/// # Errors
///
/// A store failure.
pub async fn retire(
    state: &AppState,
    (tenant, application): (Uuid, Uuid),
    environment: &str,
    entry: AuditEntry,
) -> Result<(), crate::store::StoreError> {
    let nodes = state
        .hosting
        .retire_environment(application, environment, entry)
        .await?;
    for node in nodes {
        state
            .runners
            .assign(node, tenant, application, environment, &[])
            .await?;
    }
    state.runner_hub.notify();
    let removed = state
        .databases
        .remove_environment_databases(
            tenant,
            application,
            environment,
            AuditEntry::new(
                None,
                "application.database.unbranch",
                format!("application:{application}"),
            )
            .tenant(tenant),
        )
        .await?;
    if !removed.is_empty() {
        state.database_hub.notify();
    }
    // PostgreSQL branch records stay until their instance's backups are deleted.
    for mut b in state
        .databases
        .app_branches(application)
        .await?
        .into_iter()
        .filter(|b| b.environment == environment)
    {
        if b.message.as_deref() != Some(RETIRED) || b.status != branch_status::REMOVING {
            branch_status::REMOVING.clone_into(&mut b.status);
            b.message = Some(RETIRED.into());
            state.databases.update_branch(&b).await?;
        }
    }
    Ok(())
}

/// Finishes removed previews whose PostgreSQL branches were dropped: removes the environment
/// once every drop job finished (or after [`DROP_TIMEOUT`]), then deletes the branch instances'
/// backups. Called by the hosting loop.
pub async fn maintain(state: &AppState) {
    if let Err(error) = maintain_at(state, crate::clock::now()).await {
        tracing::error!(error, "cannot finish removed database branches");
    }
}

/// [`maintain`] as of `now` (tests move time forward).
///
/// # Errors
///
/// A store or bucket failure.
pub async fn maintain_at(state: &AppState, now: time::OffsetDateTime) -> Result<(), String> {
    let removing = state
        .databases
        .removing_branches()
        .await
        .map_err(|e| e.to_string())?;
    let mut environments: BTreeMap<(Uuid, Uuid, String), Vec<DatabaseBranch>> = BTreeMap::new();
    for b in removing {
        environments
            .entry((b.tenant_id, b.application_id, b.environment.clone()))
            .or_default()
            .push(b);
    }
    for ((tenant, application, environment), branches) in environments {
        if branches
            .iter()
            .all(|b| b.message.as_deref() == Some(RETIRED))
        {
            let quiet = branches.iter().all(|b| {
                now - b.updated_at > time::Duration::try_from(BACKUPS_GRACE).unwrap_or_default()
            });
            if quiet {
                delete_backups(state, application, &environment, &branches).await?;
            }
            continue;
        }
        let mut done = true;
        for b in &branches {
            match b.drop_job {
                Some(id) => {
                    let job = state
                        .databases
                        .postgres_job(tenant, id)
                        .await
                        .map_err(|e| e.to_string())?;
                    if job.is_some_and(|j| j.active()) {
                        done = false;
                    }
                }
                None if b.message.as_deref() != Some(RETIRED) => {
                    // The instance ran another job; try once more.
                    let workload =
                        crate::hosting::workload_id(application, &environment, &b.resource);
                    let mut b = b.clone();
                    b.drop_job = queue_drop(state, tenant, &b, &workload).await?;
                    if b.drop_job.is_some() {
                        state
                            .databases
                            .update_branch(&b)
                            .await
                            .map_err(|e| e.to_string())?;
                        done = false;
                    }
                }
                None => {}
            }
        }
        let started = branches.iter().map(|b| b.updated_at).min().unwrap_or(now);
        let late = now - started > time::Duration::try_from(DROP_TIMEOUT).unwrap_or_default();
        if done || late {
            let entry = AuditEntry::new(
                None,
                "application.preview.remove",
                format!("application:{application}"),
            )
            .tenant(tenant)
            .before(json!({ "reason": "database branches dropped (ADR-0120)" }))
            .after(json!({ "environment": environment }));
            retire(state, (tenant, application), &environment, entry)
                .await
                .map_err(|e| e.to_string())?;
            tracing::info!(application = %application, environment, late, "preview removed after its branches were dropped");
        }
    }
    Ok(())
}

/// Deletes the backups and job files of the removed branch instances and their records.
async fn delete_backups(
    state: &AppState,
    application: Uuid,
    environment: &str,
    branches: &[DatabaseBranch],
) -> Result<(), String> {
    if let Some(bucket) = crate::postgres::bucket(state).await? {
        for b in branches {
            let workload = crate::hosting::workload_id(application, environment, &b.resource);
            let keys = bucket.list(&format!("postgres/{workload}/")).await?;
            for chunk in keys.chunks(1000) {
                bucket.delete(chunk.to_vec()).await?;
            }
        }
    }
    state
        .databases
        .delete_branches(application, environment)
        .await
        .map_err(|e| e.to_string())
}

/// The branches of an application by environment, for the environments view.
///
/// # Errors
///
/// A store failure.
pub async fn by_environment(
    state: &AppState,
    application: Uuid,
) -> Result<BTreeMap<String, Vec<DatabaseBranch>>, crate::store::StoreError> {
    let mut out: BTreeMap<String, Vec<DatabaseBranch>> = BTreeMap::new();
    for b in state.databases.app_branches(application).await? {
        out.entry(b.environment.clone()).or_default().push(b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
