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
use crate::store::{Application, PostgresInstance, PostgresJob, StoreError};

/// Where the runner puts a job's input file in the instance's container (on its volume).
pub const JOB_INPUT: &str = "/var/lib/postgresql/opngw-job/input";
/// Largest dump accepted for an import.
pub const MAX_IMPORT_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// A queued job no runner took within this time fails (the instance does not run, or its runner
/// predates ADR-0080).
const QUEUE_TIMEOUT: Duration = Duration::from_mins(15);
/// A running job without a result after this time fails (the runner gives a command six hours).
const RUN_TIMEOUT: Duration = Duration::from_hours(8);

/// Where an instance comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A `kind: postgres` resource of an application environment (ADR-0068).
    Application {
        id: Uuid,
        name: String,
        environment: String,
    },
    /// A standalone database (ADR-0081).
    Standalone(Box<PostgresInstance>),
}

/// A managed PostgreSQL instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Workload id: stable per instance; key prefix of its backups.
    pub workload_id: String,
    pub source: Source,
    /// The resource name, or the standalone database's name (an import is confirmed with it).
    pub resource: String,
    /// Major version.
    pub version: String,
    pub grants: Grants,
    /// Database name.
    pub database: String,
    /// What the role names derive from: the application's name, or the database's.
    pub role_base: String,
}

impl Instance {
    /// The owner and application role.
    #[must_use]
    pub fn roles(&self) -> (String, String) {
        let (_, owner, app) = postgres_names(&self.role_base);
        (owner, app)
    }

    /// The application and environment of an application's instance.
    #[must_use]
    pub fn application(&self) -> Option<(Uuid, &str, &str)> {
        match &self.source {
            Source::Application {
                id,
                name,
                environment,
            } => Some((*id, name, environment)),
            Source::Standalone(_) => None,
        }
    }

    /// The standalone database.
    #[must_use]
    pub fn standalone(&self) -> Option<&PostgresInstance> {
        match &self.source {
            Source::Standalone(instance) => Some(instance),
            Source::Application { .. } => None,
        }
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
                source: Source::Application {
                    id: app.id,
                    name: manifest.name.clone(),
                    environment: environment.name.clone(),
                },
                resource: resource.clone(),
                version: spec
                    .version
                    .clone()
                    .unwrap_or_else(|| opngw_core::manifest::POSTGRES_DEFAULT.to_owned()),
                grants: spec.grants,
                database: postgres_names(&manifest.name).0,
                role_base: manifest.name.clone(),
            });
        }
    }
    out
}

/// A standalone database as an instance.
#[must_use]
pub fn standalone_instance(instance: &PostgresInstance) -> Instance {
    Instance {
        workload_id: instance.workload_id.clone(),
        resource: instance.name.clone(),
        version: instance.version.clone(),
        grants: if instance.grants == "explicit" {
            Grants::Explicit
        } else {
            Grants::Default
        },
        database: postgres_names(&instance.name).0,
        role_base: instance.name.clone(),
        source: Source::Standalone(Box::new(instance.clone())),
    }
}

/// Every PostgreSQL instance of a tenant: its standalone databases and those of its
/// applications.
///
/// # Errors
///
/// The store failed.
pub async fn tenant_instances(state: &AppState, tenant: Uuid) -> Result<Vec<Instance>, StoreError> {
    let mut out: Vec<Instance> = state
        .databases
        .postgres_instances(tenant)
        .await?
        .iter()
        .map(standalone_instance)
        .collect();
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

/// Whether `name` can name a standalone database: a DNS label of lowercase letters, digits and
/// `-` (1–40 characters, starting with a letter) that is not one of PostgreSQL's own databases or
/// those of imports.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=40).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !name.ends_with('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !matches!(name, "postgres" | "template0" | "template1")
        && !name.starts_with("opngw")
}

/// Workload id of a standalone database.
#[must_use]
pub fn standalone_workload_id(id: Uuid) -> String {
    let hex = id.simple().to_string();
    format!("pg-{}", &hex[hex.len() - 12..])
}

/// The workload of a standalone database: the generated component of ADR-0068 with the
/// database's name in place of the application's, its own network and volume, the port published
/// on the runner's private address for the gateways, WAL archiving and base backups.
#[must_use]
pub fn standalone_workload(
    (id, tenant): (Uuid, Uuid),
    name: &str,
    version: &str,
    (grants, owner): (Grants, opngw_core::manifest::Owner),
    image: &str,
) -> opngw_core::workload::Workload {
    let component =
        opngw_core::manifest::postgres_component(name, "postgres", version, (grants, owner));
    let workload_id = standalone_workload_id(id);
    opngw_core::workload::Workload {
        tenant: tenant.to_string(),
        application: String::new(),
        environment: String::new(),
        component: component.name.clone(),
        kind: opngw_core::workload::WorkloadKind::Service,
        image: image.to_owned(),
        command: component.command,
        env: component.env,
        secrets: component.secrets,
        secret_revision: String::new(),
        port: component.port,
        publish: true,
        replicas: 1,
        cpu_millis: None,
        memory_bytes: None,
        volumes: component
            .volumes
            .iter()
            .map(|v| opngw_core::workload::Mount {
                name: format!("{workload_id}-{}", v.name),
                path: v.path.clone(),
            })
            .collect(),
        health: None,
        network: workload_id.clone(),
        postgres_backup: true,
        postgres_restore: None,
        id: workload_id,
    }
}

/// Passwords of a standalone database by container variable (superuser, owner, application
/// role), sealed together.
pub type Passwords = std::collections::BTreeMap<String, String>;

fn passwords_context(id: Uuid) -> String {
    format!("postgres-instance:{id}")
}

/// New passwords for the variables the generated component reads.
#[must_use]
pub fn new_passwords() -> Passwords {
    ["POSTGRES_PASSWORD", "PG_OWNER_PASSWORD", "PG_APP_PASSWORD"]
        .into_iter()
        .map(|v| {
            (
                v.to_owned(),
                crate::hosting::generate_value(opngw_core::manifest::Generate::Password, 32),
            )
        })
        .collect()
}

/// Seals the passwords of a standalone database.
///
/// # Errors
///
/// The vault failed.
pub fn seal_passwords(
    vault: &opngw_pki::vault::Vault,
    id: Uuid,
    passwords: &Passwords,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(passwords).map_err(|e| e.to_string())?;
    vault
        .seal(&passwords_context(id), &json)
        .map_err(|e| e.to_string())
}

/// Opens the passwords of a standalone database.
///
/// # Errors
///
/// The vault failed or the sealed data is not the passwords.
pub fn open_passwords(
    vault: &opngw_pki::vault::Vault,
    instance: &PostgresInstance,
) -> Result<Passwords, String> {
    let json = vault
        .open(&passwords_context(instance.id), &instance.sealed_secrets)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&json).map_err(|e| e.to_string())
}

/// Public host of a standalone database: `<name>.<tenant slug>.<org slug>.<domain>`.
#[must_use]
pub fn standalone_host(name: &str, tenant_slug: &str, org_slug: &str, domain: &str) -> String {
    format!(
        "{name}.{tenant_slug}.{org_slug}.{}",
        domain.trim_matches('.').to_ascii_lowercase()
    )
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
    let setup = postgres_setup("opngw_import", &instance.role_base, instance.grants);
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
