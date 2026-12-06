//! Database advisors and query logs (ADR-0125 addendum), modelled on Supabase's advisors (its
//! `splinter` lints) and query performance: findings read from the catalog of a database, and
//! the statements a PostgreSQL instance spent its time on, sampled from `pg_stat_statements`.
//!
//! Advisors read only: one catalog query per PostgreSQL instance (over the runner, as the
//! editor's owner role) and a few `PRAGMA` statements per SQLite database (over the editor's
//! token). Nothing is stored; the console and the CLI ask again.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use utoipa::ToSchema;

/// A finding of an advisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Finding {
    /// The lint, e.g. `rls_disabled_in_public` (Supabase's names where they exist).
    pub name: String,
    /// `security` or `performance`.
    pub category: String,
    /// `error`, `warn` or `info`.
    pub level: String,
    /// One line.
    pub title: String,
    /// What was found, naming the objects.
    pub detail: String,
    /// What to do about it.
    pub remediation: String,
    /// Schema of the object (`main` in SQLite).
    pub schema: String,
    /// Table the finding is about.
    pub table: String,
    /// Further object: an index, a constraint or columns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
}

/// The lints, with category, level, title and remediation.
pub const LINTS: [(&str, &str, &str, &str, &str); 7] = [
    (
        "rls_disabled_in_public",
        "security",
        "error",
        "Row level security is off on a table the application role can reach",
        "Enable it (ALTER TABLE … ENABLE ROW LEVEL SECURITY) and add policies for the \
         application role, or revoke the role's privileges on the table.",
    ),
    (
        "policy_exists_rls_disabled",
        "security",
        "error",
        "Policies exist but row level security is off",
        "The policies have no effect until ALTER TABLE … ENABLE ROW LEVEL SECURITY.",
    ),
    (
        "rls_enabled_no_policy",
        "security",
        "info",
        "Row level security is on but there is no policy",
        "The application role sees no rows; add policies (CREATE POLICY) if it should.",
    ),
    (
        "unindexed_foreign_keys",
        "performance",
        "info",
        "A foreign key has no index covering its columns",
        "Create an index on the referencing columns: joins and deletes on the referenced \
         table otherwise scan the whole table.",
    ),
    (
        "unused_index",
        "performance",
        "info",
        "An index has never been used since the statistics were reset",
        "Drop it if no query needs it; every write keeps it up to date.",
    ),
    (
        "duplicate_index",
        "performance",
        "warn",
        "Indexes with the same definition",
        "Drop all but one of them.",
    ),
    (
        "no_primary_key",
        "performance",
        "info",
        "A table without a primary key",
        "Add a primary key: rows cannot be told apart reliably (editing, logical \
         replication and change streams need one).",
    ),
];

/// A finding of `lint` about `schema.table`.
#[must_use]
pub fn finding(
    lint: &str,
    (schema, table): (&str, &str),
    object: Option<String>,
    detail: String,
) -> Finding {
    let (_, category, level, title, remediation) = LINTS
        .iter()
        .find(|l| l.0 == lint)
        .copied()
        .unwrap_or((lint, "performance", "info", lint, ""));
    Finding {
        name: lint.to_owned(),
        category: category.to_owned(),
        level: level.to_owned(),
        title: title.to_owned(),
        detail,
        remediation: remediation.to_owned(),
        schema: schema.to_owned(),
        table: table.to_owned(),
        object,
    }
}

/// Orders findings by level (errors first), category, lint, schema, table and object.
pub fn sort(findings: &mut [Finding]) {
    let rank = |level: &str| match level {
        "error" => 0,
        "warn" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        (
            rank(&a.level),
            &a.category,
            &a.name,
            &a.schema,
            &a.table,
            &a.object,
        )
            .cmp(&(
                rank(&b.level),
                &b.category,
                &b.name,
                &b.schema,
                &b.table,
                &b.object,
            ))
    });
}

/// `'text'` with quotes doubled.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The one catalog query of the PostgreSQL advisors: rows of `(lint, schema, table, object)`
/// for every lint of [`LINTS`]. `app` is the application role, whose reach decides what is
/// exposed. System schemas, `auth` and objects of extensions are left out.
#[must_use]
pub fn postgres_query(app: &str) -> String {
    let app = literal(app);
    let user_schema = "n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', 'auth')";
    let not_extension = "NOT EXISTS (SELECT 1 FROM pg_depend dep WHERE dep.classid = \
         'pg_class'::regclass AND dep.objid = c.oid AND dep.deptype = 'e')";
    format!(
        "SELECT 'rls_disabled_in_public', n.nspname, c.relname, NULL::text \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') AND NOT c.relrowsecurity AND {user_schema} \
         AND {not_extension} \
         AND has_schema_privilege({app}, n.oid, 'USAGE') \
         AND (has_table_privilege({app}, c.oid, 'SELECT') \
           OR has_table_privilege({app}, c.oid, 'INSERT') \
           OR has_table_privilege({app}, c.oid, 'UPDATE') \
           OR has_table_privilege({app}, c.oid, 'DELETE')) \
         UNION ALL \
         SELECT 'policy_exists_rls_disabled', n.nspname, c.relname, \
           string_agg(p.polname, ', ' ORDER BY p.polname) \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_policy p ON p.polrelid = c.oid \
         WHERE NOT c.relrowsecurity AND {user_schema} GROUP BY n.nspname, c.relname \
         UNION ALL \
         SELECT 'rls_enabled_no_policy', n.nspname, c.relname, NULL \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND {user_schema} \
         AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) \
         UNION ALL \
         SELECT 'unindexed_foreign_keys', n.nspname, c.relname, con.conname || ' (' || \
           (SELECT string_agg(a.attname, ', ' ORDER BY k.ord) \
            FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) \
            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum) || ')' \
         FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE con.contype = 'f' AND {user_schema} AND {not_extension} \
         AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = con.conrelid \
           AND (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(con.conkey)] \
             @> con.conkey \
           AND (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(con.conkey)] \
             <@ con.conkey) \
         UNION ALL \
         SELECT 'unused_index', s.schemaname, s.relname, s.indexrelname \
         FROM pg_stat_user_indexes s JOIN pg_index i ON i.indexrelid = s.indexrelid \
         JOIN pg_class c ON c.oid = s.relid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE s.idx_scan = 0 AND NOT i.indisunique AND NOT i.indisprimary \
         AND {user_schema} AND {not_extension} \
         UNION ALL \
         SELECT 'duplicate_index', n.nspname, c.relname, \
           string_agg(ic.relname, ', ' ORDER BY ic.relname) \
         FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid \
         JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE {user_schema} AND {not_extension} \
         GROUP BY n.nspname, c.relname, i.indkey::text, i.indclass::text, \
           i.indcollation::text, i.indoption::text, i.indisunique, \
           COALESCE(pg_get_expr(i.indexprs, i.indrelid), ''), \
           COALESCE(pg_get_expr(i.indpred, i.indrelid), '') \
         HAVING count(*) > 1 \
         UNION ALL \
         SELECT 'no_primary_key', n.nspname, c.relname, NULL \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition AND {user_schema} \
         AND {not_extension} \
         AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary)"
    )
}

/// Findings from the rows of [`postgres_query`].
#[must_use]
pub fn postgres_findings(rows: &[Vec<Option<String>>], app: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = rows
        .iter()
        .filter_map(|row| {
            let lint = row.first()?.as_deref()?;
            let schema = row.get(1)?.as_deref()?;
            let table = row.get(2)?.as_deref()?;
            let object = row.get(3).cloned().flatten();
            let name = format!("{schema}.{table}");
            let detail = match (lint, object.as_deref()) {
                ("rls_disabled_in_public", _) => format!(
                    "{name} can be read or written by the application role {app} and row level \
                     security is off: every row is reachable."
                ),
                ("policy_exists_rls_disabled", Some(policies)) => {
                    format!("{name} has the policies {policies}, but row level security is off.")
                }
                ("rls_enabled_no_policy", _) => format!(
                    "{name} has row level security but no policy: only its owner sees rows."
                ),
                ("unindexed_foreign_keys", Some(key)) => {
                    format!("The foreign key {key} of {name} has no index.")
                }
                ("unused_index", Some(index)) => {
                    format!("The index {index} on {name} has not been scanned.")
                }
                ("duplicate_index", Some(indexes)) => {
                    format!("The indexes {indexes} on {name} are the same.")
                }
                ("no_primary_key", _) => format!("{name} has no primary key."),
                _ => return None,
            };
            Some(finding(lint, (schema, table), object, detail))
        })
        .collect();
    sort(&mut out);
    out
}

/// What the SQLite advisors read of one table: its foreign keys (`PRAGMA foreign_key_list`:
/// constraint id and columns in order) and its indexes (`PRAGMA index_list` and
/// `PRAGMA index_info`: name and columns in order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SqliteTable {
    pub name: String,
    /// Constraint id → referencing columns in key order, with the referenced table.
    pub foreign_keys: BTreeMap<i64, (String, Vec<String>)>,
    /// Index name → columns in order (`None` for an expression).
    pub indexes: Vec<(String, Vec<Option<String>>)>,
}

/// Findings of the SQLite advisors: foreign keys without an index whose leading columns are the
/// key's, and indexes with the same columns as another of the same table. SQLite keeps no index
/// usage statistics and has no row level security, so the other lints do not apply.
#[must_use]
pub fn sqlite_findings(tables: &[SqliteTable]) -> Vec<Finding> {
    let mut out = Vec::new();
    for table in tables {
        for (parent, columns) in table.foreign_keys.values() {
            let wanted: BTreeSet<&str> = columns.iter().map(String::as_str).collect();
            let covered = table.indexes.iter().any(|(_, index)| {
                index.len() >= columns.len()
                    && index[..columns.len()]
                        .iter()
                        .map(|c| c.as_deref().unwrap_or_default())
                        .collect::<BTreeSet<&str>>()
                        == wanted
            });
            if !covered {
                let key = format!("({}) → {parent}", columns.join(", "));
                out.push(finding(
                    "unindexed_foreign_keys",
                    ("main", &table.name),
                    Some(key.clone()),
                    format!("The foreign key {key} of {} has no index.", table.name),
                ));
            }
        }
        let mut seen: BTreeMap<&[Option<String>], Vec<&str>> = BTreeMap::new();
        for (name, columns) in &table.indexes {
            if columns.iter().all(Option::is_some) {
                seen.entry(columns.as_slice()).or_default().push(name);
            }
        }
        for names in seen.values().filter(|n| n.len() > 1) {
            let mut names = names.clone();
            names.sort_unstable();
            let names = names.join(", ");
            out.push(finding(
                "duplicate_index",
                ("main", &table.name),
                Some(names.clone()),
                format!("The indexes {names} on {} are the same.", table.name),
            ));
        }
    }
    sort(&mut out);
    out
}

/// Statements slower than this on average within a sampling window are logged (ADR-0125
/// addendum), unless the request names another threshold.
pub const SLOW_MS: f64 = 100.0;
/// How often the control plane samples `pg_stat_statements`.
pub const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(300);
/// How long samples are kept.
pub const SAMPLE_RETENTION: time::Duration = time::Duration::days(7);
/// Statements read per instance and sample (the most time-consuming).
pub const SAMPLE_STATEMENTS: u32 = 200;
/// Longest statement text kept.
pub const MAX_QUERY_TEXT: usize = 4096;

/// The statements of `pg_stat_statements` of the instance's database run by its owner or
/// application role, most time first: `queryid, query, calls, total_exec_time,
/// mean_exec_time, max_exec_time, rows`.
#[must_use]
pub fn statements_query((owner, app): (&str, &str), order: &str, limit: u32) -> String {
    let order = match order {
        "mean" => "s.mean_exec_time",
        "calls" => "s.calls",
        "max" => "s.max_exec_time",
        _ => "s.total_exec_time",
    };
    format!(
        "SELECT s.queryid::text, s.query, s.calls, s.total_exec_time, s.mean_exec_time, \
         s.max_exec_time, s.rows FROM pg_stat_statements s \
         JOIN pg_database d ON d.oid = s.dbid \
         JOIN pg_roles r ON r.oid = s.userid \
         WHERE d.datname = current_database() AND r.rolname IN ({}, {}) \
         AND s.queryid IS NOT NULL \
         ORDER BY {order} DESC LIMIT {limit}",
        literal(owner),
        literal(app)
    )
}

/// One statement of `pg_stat_statements`, cumulative since its statistics were reset.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Statement {
    /// `pg_stat_statements.queryid`.
    pub query_id: String,
    /// The normalized text (constants as `$1`, …), cut at 4096 bytes.
    pub query: String,
    pub calls: i64,
    pub total_ms: f64,
    pub mean_ms: f64,
    pub max_ms: f64,
    pub rows: i64,
}

/// Statements from the rows of [`statements_query`] (texts, as the editor returns them).
#[must_use]
pub fn statements(rows: &[Vec<Option<String>>]) -> Vec<Statement> {
    let number = |row: &[Option<String>], i: usize| -> f64 {
        row.get(i)
            .cloned()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0)
    };
    let integer = |row: &[Option<String>], i: usize| -> i64 {
        row.get(i)
            .cloned()
            .flatten()
            .and_then(|v| v.parse::<f64>().ok())
            .map_or(0, |v| {
                #[allow(clippy::cast_possible_truncation)]
                let v = v as i64;
                v
            })
    };
    rows.iter()
        .filter_map(|row| {
            let query_id = row.first().cloned().flatten()?;
            let mut query = row.get(1).cloned().flatten().unwrap_or_default();
            if query.len() > MAX_QUERY_TEXT {
                let mut end = MAX_QUERY_TEXT;
                while !query.is_char_boundary(end) {
                    end -= 1;
                }
                query.truncate(end);
            }
            Some(Statement {
                query_id,
                query,
                calls: integer(row, 2),
                total_ms: number(row, 3),
                mean_ms: number(row, 4),
                max_ms: number(row, 5),
                rows: integer(row, 6),
            })
        })
        .collect()
}

/// The key of a PostgreSQL instance's query log.
#[must_use]
pub fn postgres_key(workload: &str) -> String {
    format!("postgres:{workload}")
}

/// When this control plane last sampled.
static SAMPLED: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// One pass of the query-log sampler (from the hosting loop, at most every [`SAMPLE_EVERY`]):
/// reads the most expensive statements of every running PostgreSQL instance and records the
/// slow windows. Instances that do not collect statistics yet (not redeployed since) are
/// skipped quietly; several control planes sampling at once write each window once.
pub fn sample(state: &std::sync::Arc<crate::api::AppState>) {
    {
        let mut sampled = SAMPLED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sampled.is_some_and(|at| at.elapsed() < SAMPLE_EVERY) {
            return;
        }
        *sampled = Some(std::time::Instant::now());
    }
    let state = std::sync::Arc::clone(state);
    tokio::spawn(async move {
        for (tenant, instance, node) in running_instances(&state).await {
            let (owner, app) = instance.roles();
            let query = opngw_proto::runner::Query {
                workload: instance.workload_id.clone(),
                user: owner.clone(),
                database: instance.database.clone(),
                sql: statements_query((&owner, &app), "total", SAMPLE_STATEMENTS),
                write: false,
                max_rows: SAMPLE_STATEMENTS,
                timeout_ms: 10_000,
                ..Default::default()
            };
            let answer = match state
                .runner_hub
                .query(node, query, std::time::Duration::from_secs(20))
                .await
            {
                Ok(answer) if answer.error.is_empty() && answer.sqlstate.is_empty() => answer,
                Ok(answer) => {
                    if !statements_unavailable(&answer.message) {
                        tracing::debug!(
                            workload = instance.workload_id,
                            error = answer.error,
                            message = answer.message,
                            "cannot sample statements"
                        );
                    }
                    continue;
                }
                Err(error) => {
                    tracing::debug!(
                        workload = instance.workload_id,
                        error,
                        "cannot sample statements"
                    );
                    continue;
                }
            };
            let rows: Vec<Vec<Option<String>>> = answer
                .rows
                .iter()
                .map(|row| {
                    row.values
                        .iter()
                        .map(|v| (!v.null).then(|| v.text.clone()))
                        .collect()
                })
                .collect();
            if let Err(error) = state
                .databases
                .record_query_sample(
                    (tenant, &postgres_key(&instance.workload_id)),
                    &statements(&rows),
                    SLOW_MS,
                    crate::clock::now(),
                )
                .await
            {
                tracing::warn!(workload = instance.workload_id, error = %error, "cannot record a query sample");
            }
        }
    });
}

/// Every PostgreSQL instance with a running container: the tenant, the instance and its node.
async fn running_instances(
    state: &crate::api::AppState,
) -> Vec<(uuid::Uuid, crate::postgres::Instance, uuid::Uuid)> {
    let mut out = Vec::new();
    let running = |c: &crate::store::ContainerState, workload: &str| {
        c.workload_id == workload
            && c.replica == 0
            && matches!(c.state.as_str(), "running" | "healthy")
    };
    if let Ok(deployments) = state.hosting.live_app_deployments().await {
        for d in deployments {
            let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
                continue;
            };
            let Ok(containers) = state.runners.application_containers(d.application_id).await
            else {
                continue;
            };
            for resource in manifest.resources.keys() {
                let Some(instance) = crate::postgres::environment_instance(
                    d.application_id,
                    &manifest,
                    &d.environment,
                    resource,
                ) else {
                    continue;
                };
                if let Some(c) = containers
                    .iter()
                    .find(|c| running(c, &instance.workload_id))
                {
                    out.push((d.tenant_id, instance, c.node_id));
                }
            }
        }
    }
    if let Ok(standalone) = state.databases.every_postgres_instance().await {
        let mut by_tenant: std::collections::BTreeMap<
            uuid::Uuid,
            Vec<crate::store::ContainerState>,
        > = std::collections::BTreeMap::new();
        for p in standalone {
            if let std::collections::btree_map::Entry::Vacant(entry) = by_tenant.entry(p.tenant_id)
            {
                entry.insert(
                    state
                        .runners
                        .standalone_containers(p.tenant_id)
                        .await
                        .unwrap_or_default(),
                );
            }
            let instance = crate::postgres::standalone_instance(&p);
            if let Some(c) = by_tenant
                .get(&p.tenant_id)
                .and_then(|cs| cs.iter().find(|c| running(c, &instance.workload_id)))
            {
                out.push((p.tenant_id, instance, c.node_id));
            }
        }
    }
    out
}

/// Whether a PostgreSQL error means `pg_stat_statements` is not loaded or not created yet.
#[must_use]
pub fn statements_unavailable(message: &str) -> bool {
    message.contains("pg_stat_statements")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(values: &[Option<&str>]) -> Vec<Option<String>> {
        values.iter().map(|v| v.map(str::to_owned)).collect()
    }

    #[test]
    fn postgres_rows_become_sorted_findings() {
        let rows = vec![
            row(&[
                Some("unused_index"),
                Some("public"),
                Some("posts"),
                Some("posts_title"),
            ]),
            row(&[
                Some("rls_disabled_in_public"),
                Some("public"),
                Some("users"),
                None,
            ]),
            row(&[
                Some("unindexed_foreign_keys"),
                Some("public"),
                Some("posts"),
                Some("posts_author_fkey (author_id)"),
            ]),
            row(&[Some("no_primary_key"), Some("public"), Some("log"), None]),
            row(&[Some("unknown"), Some("public"), Some("x"), None]),
        ];
        let findings = postgres_findings(&rows, "shop_app");
        let names: Vec<&str> = findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "rls_disabled_in_public",
                "no_primary_key",
                "unindexed_foreign_keys",
                "unused_index"
            ]
        );
        assert_eq!(findings[0].level, "error");
        assert_eq!(findings[0].category, "security");
        assert!(findings[0].detail.contains("shop_app"));
        assert_eq!(findings[3].object.as_deref(), Some("posts_title"));
    }

    #[test]
    fn the_catalog_query_quotes_the_role() {
        let sql = postgres_query("o'brien");
        assert!(sql.contains("'o''brien'"));
        for (lint, ..) in LINTS {
            assert!(sql.contains(&format!("'{lint}'")), "{lint}");
        }
    }

    #[test]
    fn sqlite_foreign_keys_need_a_leading_index() {
        let table = |name: &str, fk: &[&str], indexes: &[(&str, &[&str])]| SqliteTable {
            name: name.into(),
            foreign_keys: if fk.is_empty() {
                BTreeMap::new()
            } else {
                BTreeMap::from([(
                    0,
                    (
                        "users".to_owned(),
                        fk.iter().map(|c| (*c).to_owned()).collect(),
                    ),
                )])
            },
            indexes: indexes
                .iter()
                .map(|(n, cols)| {
                    (
                        (*n).to_owned(),
                        cols.iter().map(|c| Some((*c).to_owned())).collect(),
                    )
                })
                .collect(),
        };
        let findings = sqlite_findings(&[
            table("posts", &["author_id"], &[]),
            table(
                "comments",
                &["author_id"],
                &[("c_author", &["author_id", "created"])],
            ),
            table(
                "likes",
                &["author_id"],
                &[("l_other", &["created", "author_id"])],
            ),
            table("tags", &[], &[("a", &["name"]), ("b", &["name"])]),
        ]);
        let found: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.name.as_str(), f.table.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("duplicate_index", "tags"),
                ("unindexed_foreign_keys", "likes"),
                ("unindexed_foreign_keys", "posts")
            ]
        );
        assert_eq!(findings[0].object.as_deref(), Some("a, b"));
    }

    #[test]
    fn statements_are_read_from_texts() {
        let rows = vec![row(&[
            Some("-42"),
            Some("SELECT $1"),
            Some("10"),
            Some("2500.5"),
            Some("250.05"),
            Some("900"),
            Some("10"),
        ])];
        let s = statements(&rows);
        assert_eq!(s[0].query_id, "-42");
        assert_eq!(s[0].calls, 10);
        assert!((s[0].mean_ms - 250.05).abs() < 1e-9);
        assert!(statements_query(("o", "a"), "mean", 5).contains("ORDER BY s.mean_exec_time"));
        assert!(statements_unavailable(
            "pg_stat_statements must be loaded via \"shared_preload_libraries\""
        ));
    }
}
