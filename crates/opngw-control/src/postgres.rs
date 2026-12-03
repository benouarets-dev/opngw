//! Managed PostgreSQL instances of a tenant (ADR-0068) and their exports and imports (ADR-0080).
//!
//! An export or import is a job on the instance's workload: the runner that runs it executes the
//! job's script in the container (`docker exec`, as `postgres`), with the uploaded file copied in
//! (imports) or the standard output stored (exports). Files live in the PostgreSQL backup bucket
//! below `postgres/<workload>/exports/` and `…/imports/`. The scripts are made here, next to the
//! init script they mirror, so the runner stays generic.

use std::time::Duration;

use opngw_core::manifest::{Grants, postgres_names, postgres_setup};
use opngw_database::backup::ObjectStore as _;
use opngw_database::s3::S3Store;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{Application, PostgresJob, StoreError};

/// Where the runner puts a job's input file in the instance's container (on its volume).
pub const JOB_INPUT: &str = "/var/lib/postgresql/opngw-job/input";
/// Largest dump accepted for an import.
pub const MAX_IMPORT_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// A queued job no runner took within this time fails (the instance does not run, or its runner
/// predates ADR-0080).
const QUEUE_TIMEOUT: Duration = Duration::from_mins(15);
/// A running job without a result after this time fails (the runner gives a command six hours).
const RUN_TIMEOUT: Duration = Duration::from_hours(8);

/// A PostgreSQL instance an application environment declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Workload id: stable per application, environment and resource; key prefix of its backups.
    pub workload_id: String,
    pub application_id: Uuid,
    pub application: String,
    pub environment: String,
    pub resource: String,
    /// Major version.
    pub version: String,
    pub grants: Grants,
    /// Database name.
    pub database: String,
}

impl Instance {
    /// The owner and application role.
    #[must_use]
    pub fn roles(&self) -> (String, String) {
        let (_, owner, app) = postgres_names(&self.application);
        (owner, app)
    }
}

/// The PostgreSQL instances an application declares: every environment × every PostgreSQL
/// resource run by opngw, from its stored manifest.
#[must_use]
pub fn application_instances(app: &Application) -> Vec<Instance> {
    let Ok(manifest) = opngw_core::manifest::parse(&app.manifest) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for environment in &manifest.environments {
        for (resource, spec) in manifest.resources.iter().filter(|(_, s)| s.runs_postgres()) {
            out.push(Instance {
                workload_id: crate::hosting::workload_id(app.id, &environment.name, resource),
                application_id: app.id,
                application: manifest.name.clone(),
                environment: environment.name.clone(),
                resource: resource.clone(),
                version: spec
                    .version
                    .clone()
                    .unwrap_or_else(|| opngw_core::manifest::POSTGRES_DEFAULT.to_owned()),
                grants: spec.grants,
                database: postgres_names(&manifest.name).0,
            });
        }
    }
    out
}

/// Every PostgreSQL instance of a tenant's applications, by application name, environment and
/// resource.
///
/// # Errors
///
/// The store failed.
pub async fn tenant_instances(state: &AppState, tenant: Uuid) -> Result<Vec<Instance>, StoreError> {
    let mut out = Vec::new();
    let mut offset = 0;
    loop {
        let (apps, total) = state
            .applications
            .applications(tenant, "", offset, 200)
            .await?;
        offset += i64::try_from(apps.len()).unwrap_or(i64::MAX);
        out.extend(apps.iter().flat_map(application_instances));
        if apps.is_empty() || offset >= total {
            break;
        }
    }
    Ok(out)
}

/// Whether a key of the PostgreSQL backup bucket is a job's file, not a backup.
#[must_use]
pub fn job_file(key: &str) -> bool {
    key.strip_prefix("postgres/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, rest)| rest.starts_with("exports/") || rest.starts_with("imports/"))
}

/// `custom` for a `pg_dump -Fc` archive (it starts with `PGDMP`), else `sql`.
#[must_use]
pub fn format_of(start: &[u8]) -> &'static str {
    if start.starts_with(b"PGDMP") {
        "custom"
    } else {
        "sql"
    }
}

/// Script of an export: the whole database in `pg_dump`'s custom format on standard output, taken
/// by the superuser over the local socket while the instance keeps serving.
#[must_use]
pub fn export_script(instance: &Instance) -> String {
    format!(
        "set -eu\nexec pg_dump -U postgres -d {} -Fc\n",
        instance.database
    )
}

/// Script of an import that replaces the database with the dump at [`JOB_INPUT`]:
///
/// 1. a new database `opngw_import` gets the privileges of the init script ([`postgres_setup`]);
/// 2. the dump is restored into it as the owner role (`pg_restore --no-owner`, ACLs only with
///    `grants: explicit`; plain SQL through `psql`), stopping at the first error;
/// 3. only then the live database is swapped: new connections of the roles are refused, open ones
///    ended, the old database renamed away, the new one renamed to its name and the old one
///    dropped.
///
/// Any failure before the swap leaves the live database untouched. A swap interrupted between the
/// renames is repaired by the next import.
#[must_use]
pub fn import_script(instance: &Instance, format: &str) -> String {
    let database = &instance.database;
    let (owner, _) = instance.roles();
    let setup = postgres_setup("opngw_import", &instance.application, instance.grants);
    let acl = if instance.grants == Grants::Explicit {
        ""
    } else {
        " --no-acl"
    };
    let restore = if format == "custom" {
        format!(
            "pg_restore -U {owner} -d opngw_import --no-owner{acl} --no-tablespaces \
             --no-security-labels --no-subscriptions --no-publications --exit-on-error \"$F\"\n"
        )
    } else {
        format!("psql -X -q -v ON_ERROR_STOP=1 -U {owner} -d opngw_import -f \"$F\" >/dev/null\n")
    };
    format!(
        "set -eu\n\
         F={JOB_INPUT}\n\
         export PGOPTIONS='-c client_min_messages=warning'\n\
         admin() {{ psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres \"$@\"; }}\n\
         if [ \"$(admin -Atc \"SELECT count(*) FROM pg_database WHERE datname = '{database}'\")\" = 0 ]; then\n\
           admin -c 'ALTER DATABASE opngw_previous RENAME TO {database}' \
         -c 'ALTER DATABASE {database} CONNECTION LIMIT -1'\n\
         fi\n\
         admin -c 'ALTER DATABASE {database} CONNECTION LIMIT -1' \
         -c 'DROP DATABASE IF EXISTS opngw_previous WITH (FORCE)' \
         -c 'DROP DATABASE IF EXISTS opngw_import WITH (FORCE)'\n\
         trap \"admin -c 'DROP DATABASE IF EXISTS opngw_import WITH (FORCE)' >/dev/null 2>&1 || true\" EXIT\n\
         admin -c 'CREATE DATABASE opngw_import TEMPLATE template0'\n\
         psql -X -q -v ON_ERROR_STOP=1 -U postgres -d opngw_import <<'SQL'\n\
         {setup}\
         SQL\n\
         {restore}\
         admin -c 'ALTER DATABASE {database} CONNECTION LIMIT 0'\n\
         i=0\n\
         until admin -c \"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity \
         WHERE datname = '{database}' AND pid <> pg_backend_pid()\" \
         -c 'ALTER DATABASE {database} RENAME TO opngw_previous' >/dev/null 2>&1; do\n\
           i=$((i + 1))\n\
           if [ $i -ge 10 ]; then\n\
             admin -c 'ALTER DATABASE {database} CONNECTION LIMIT -1'\n\
             echo 'connections to the database did not end' >&2\n\
             exit 1\n\
           fi\n\
           sleep 1\n\
         done\n\
         if ! admin -c 'ALTER DATABASE opngw_import RENAME TO {database}'; then\n\
           admin -c 'ALTER DATABASE opngw_previous RENAME TO {database}' \
         -c 'ALTER DATABASE {database} CONNECTION LIMIT -1'\n\
           exit 1\n\
         fi\n\
         admin -c 'DROP DATABASE opngw_previous WITH (FORCE)'\n"
    )
}

/// The PostgreSQL backup bucket; `None` without `[hosting] backup_endpoint` or vault.
///
/// # Errors
///
/// The credentials cannot be derived.
pub async fn bucket(state: &AppState) -> Result<Option<S3Store>, String> {
    let Some(endpoint) = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
    else {
        return Ok(None);
    };
    if state.vault.is_none() {
        return Ok(None);
    }
    crate::transfer_data::backup_store(state, &endpoint, crate::storage::BackupBucket::Postgres)
        .await
        .map(Some)
        .map_err(|e| e.to_string())
}

/// What the backups of an instance cover.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Backups {
    /// Start of the newest base backup.
    pub latest_base: Option<OffsetDateTime>,
    /// Earliest time a point-in-time restore can go back to: the oldest base backup, at most
    /// seven days back (ADR-0070).
    pub oldest_restorable: Option<OffsetDateTime>,
}

/// Reads the base backups of an instance from the bucket keys
/// (`postgres/<workload>/base/<unix ms>-<segment>.tar.gz`).
#[must_use]
pub fn backups(keys: &[String], workload: &str, now: OffsetDateTime) -> Backups {
    let base = format!("postgres/{workload}/base/");
    let times: Vec<OffsetDateTime> = keys
        .iter()
        .filter_map(|k| {
            k.strip_prefix(&base)?
                .split_once('-')?
                .0
                .parse::<i128>()
                .ok()
        })
        .filter_map(|ms| OffsetDateTime::from_unix_timestamp_nanos(ms * 1_000_000).ok())
        .collect();
    Backups {
        latest_base: times.iter().max().copied(),
        oldest_restorable: times
            .iter()
            .min()
            .map(|oldest| (*oldest).max(now - time::Duration::days(7))),
    }
}

/// The backups of an instance; empty when the bucket cannot be read.
pub async fn instance_backups(bucket: Option<&S3Store>, workload: &str) -> Backups {
    let Some(bucket) = bucket else {
        return Backups::default();
    };
    match bucket.list(&format!("postgres/{workload}/base/")).await {
        Ok(keys) => backups(&keys, workload, crate::clock::now()),
        Err(error) => {
            tracing::warn!(workload, error, "cannot list PostgreSQL backups");
            Backups::default()
        }
    }
}

/// Fails jobs no runner took or finished in time and removes files no longer needed: exports
/// after seven days, imports once they finished. Called by the hosting loop.
pub async fn maintain(state: &AppState) {
    let now = crate::clock::now();
    let queued = now - time::Duration::try_from(QUEUE_TIMEOUT).unwrap_or(time::Duration::ZERO);
    let started = now - time::Duration::try_from(RUN_TIMEOUT).unwrap_or(time::Duration::ZERO);
    match state
        .databases
        .fail_stale_postgres_jobs(queued, started)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::warn!(jobs = n, "PostgreSQL jobs failed without a runner result"),
        Err(err) => tracing::error!(error = %err, "cannot check PostgreSQL jobs"),
    }
    let jobs: Vec<PostgresJob> = match state.databases.removable_postgres_files(now).await {
        Ok(jobs) if !jobs.is_empty() => jobs,
        Ok(_) => return,
        Err(err) => {
            tracing::error!(error = %err, "cannot list PostgreSQL job files");
            return;
        }
    };
    let bucket = match bucket(state).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(error, "cannot open the PostgreSQL backup bucket");
            return;
        }
    };
    for job in jobs {
        match bucket.delete(vec![job.key()]).await {
            Ok(()) => {
                if let Err(err) = state.databases.postgres_file_removed(job.id).await {
                    tracing::error!(error = %err, "cannot record a removed PostgreSQL job file");
                }
            }
            Err(error) => {
                tracing::warn!(job = %job.id, error, "cannot remove a PostgreSQL job file");
            }
        }
    }
}

#[cfg(test)]
mod tests;
