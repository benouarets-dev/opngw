//! The structured schema of a database and the statements of the table editor (ADR-0126
//! addendum "Table, relation and policy editor"), modelled on Supabase's `pg-meta`: tables with
//! their columns, indexes, foreign keys, row level security and policies, read from the catalog
//! of a SQLite database or a PostgreSQL instance; and the DDL that creates, changes and drops
//! indexes, foreign keys, row level security and policies.
//!
//! Every change is a list of generated statements the console shows before it applies them
//! (`dry_run`); they run as one transaction (a SQLite batch, or one PostgreSQL statement — a
//! `DO` block when there are several, since the runner's editor call runs exactly one).
//! Identifiers are always quoted; expressions (partial index predicates, `USING`, `WITH CHECK`)
//! are the caller's SQL in parentheses, as in the editor's own statements.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Most tables one schema answer describes.
pub const MAX_TABLES: usize = 500;
/// Longest identifier (PostgreSQL's `NAMEDATALEN - 1`).
const MAX_NAME: usize = 63;
/// Longest expression.
const MAX_EXPRESSION: usize = 16 * 1024;

/// A column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SchemaColumn {
    pub name: String,
    /// Declared type (SQLite) or `format_type` (PostgreSQL).
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub nullable: bool,
    pub default: Option<String>,
    pub primary_key: bool,
    /// PostgreSQL identity columns: `always` or `by_default`.
    #[serde(default)]
    pub identity: Option<String>,
    /// Generated columns: `stored` (PostgreSQL, SQLite) or `virtual` (SQLite).
    #[serde(default)]
    pub generated: Option<String>,
}

/// An index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SchemaIndex {
    pub name: String,
    /// Key columns in order; `null` for an expression.
    pub columns: Vec<Option<String>>,
    pub unique: bool,
    /// The primary key's index.
    pub primary: bool,
    /// The `WHERE` of a partial index.
    pub predicate: Option<String>,
    /// PostgreSQL: `btree`, `hash`, `gin`, `gist`, `spgist`, `brin`, `hnsw`, …
    pub method: Option<String>,
    /// The statement that makes it, where the database keeps one.
    pub definition: Option<String>,
}

/// The other end of a foreign key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ForeignKeyTarget {
    pub schema: String,
    pub table: String,
    /// Empty in SQLite when the key refers to the primary key without naming it.
    pub columns: Vec<String>,
}

/// A foreign key (a relation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ForeignKey {
    /// The constraint's name; SQLite keeps none.
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub references: ForeignKeyTarget,
    /// `no_action`, `restrict`, `cascade`, `set_null` or `set_default`.
    pub on_delete: String,
    pub on_update: String,
    /// PostgreSQL's `pg_get_constraintdef`.
    pub definition: Option<String>,
}

/// Row level security of a PostgreSQL table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RowSecurity {
    /// `ENABLE ROW LEVEL SECURITY`.
    pub enabled: bool,
    /// `FORCE ROW LEVEL SECURITY`: also for the table's owner.
    pub forced: bool,
}

/// A row level security policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Policy {
    pub name: String,
    /// `all`, `select`, `insert`, `update` or `delete`.
    pub command: String,
    /// `PERMISSIVE` (default) or `RESTRICTIVE`.
    pub permissive: bool,
    /// Role names; `public` for every role.
    pub roles: Vec<String>,
    /// The `USING` expression.
    pub using: Option<String>,
    /// The `WITH CHECK` expression.
    pub with_check: Option<String>,
}

/// A table or view with its structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SchemaTable {
    pub schema: String,
    pub name: String,
    /// `table`, `view`, `materialized_view`, `foreign_table` or `partitioned_table`.
    pub kind: String,
    pub columns: Vec<SchemaColumn>,
    pub indexes: Vec<SchemaIndex>,
    pub foreign_keys: Vec<ForeignKey>,
    /// PostgreSQL only.
    pub row_security: Option<RowSecurity>,
    pub policies: Vec<Policy>,
}

/// The roles of a PostgreSQL instance, for policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SchemaRoles {
    /// Owns the schema (migrations).
    pub owner: String,
    /// The application's role; row level security applies to it.
    pub app: String,
}

/// The structure of a schema: tables, their indexes, relations and policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DatabaseSchema {
    /// `sqlite` or `postgres`.
    pub engine: String,
    pub schema: String,
    pub tables: Vec<SchemaTable>,
    /// More than 500 tables: filter with `table`.
    pub truncated: bool,
    /// PostgreSQL only.
    pub roles: Option<SchemaRoles>,
}

/// The engine statements are made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Sqlite,
    Postgres,
}

// ---- Inputs ----

/// A new index.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IndexInput {
    /// `main` in SQLite; `public` by default in PostgreSQL.
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    /// Default: `<table>_<columns>_idx`.
    #[serde(default)]
    pub name: Option<String>,
    /// Key columns, at least one.
    pub columns: Vec<String>,
    #[serde(default)]
    pub unique: bool,
    /// A partial index's `WHERE` expression.
    #[serde(default, rename = "where")]
    pub predicate: Option<String>,
    /// PostgreSQL: `btree` (default), `hash`, `gin`, `gist`, `spgist` or `brin`.
    #[serde(default)]
    pub method: Option<String>,
    /// Only return the statements.
    #[serde(default)]
    pub dry_run: bool,
}

/// A new name of an index (PostgreSQL).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IndexChange {
    pub name: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// A new foreign key (PostgreSQL).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForeignKeyInput {
    /// Default `public`.
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    /// Default: `<table>_<columns>_fkey`.
    #[serde(default)]
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub references: ForeignKeyReference,
    /// `no_action` (default), `restrict`, `cascade`, `set_null` or `set_default`.
    #[serde(default)]
    pub on_delete: Option<String>,
    #[serde(default)]
    pub on_update: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// What a new foreign key refers to.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForeignKeyReference {
    /// Default: the key's schema.
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    /// Default: the referenced table's primary key.
    #[serde(default)]
    pub columns: Vec<String>,
}

/// A foreign key's new definition (PostgreSQL): the constraint is dropped and added again in one
/// transaction, as PostgreSQL cannot change its columns or actions in place.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForeignKeyChange {
    /// Default: the current name.
    #[serde(default)]
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub references: ForeignKeyReference,
    #[serde(default)]
    pub on_delete: Option<String>,
    #[serde(default)]
    pub on_update: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Row level security of a table (PostgreSQL).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RowSecurityInput {
    pub enabled: bool,
    /// `true`: also for the table's owner (`FORCE`); `false`: `NO FORCE`; absent: unchanged.
    #[serde(default)]
    pub forced: Option<bool>,
    #[serde(default)]
    pub dry_run: bool,
}

/// A new policy (PostgreSQL).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyInput {
    /// Default `public`.
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    pub name: String,
    /// `all` (default), `select`, `insert`, `update` or `delete`.
    #[serde(default)]
    pub command: Option<String>,
    /// `false`: `RESTRICTIVE`. Default `true`.
    #[serde(default)]
    pub permissive: Option<bool>,
    /// Role names, `public` (default), `current_user` or `session_user`.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Rows a statement may see or change (not for `insert`).
    #[serde(default)]
    pub using: Option<String>,
    /// Rows a statement may write (not for `select` and `delete`).
    #[serde(default)]
    pub with_check: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Changes of a policy (PostgreSQL's `ALTER POLICY`: name, roles and expressions; the command
/// and `permissive` need a new policy). `using` and `with_check` are absent (unchanged), `null`
/// (removed) or an expression (set). `ALTER POLICY` only replaces expressions, so a removal drops
/// the policy and creates it again with the rest of its definition, in the same transaction.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// Absent: unchanged; `null`: removed; an expression: the new `USING`.
    #[allow(clippy::option_option)] // absent, null and a value are three cases
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub using: Option<Option<String>>,
    /// Absent: unchanged; `null`: removed; an expression: the new `WITH CHECK`.
    #[allow(clippy::option_option)]
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub with_check: Option<Option<String>>,
    #[serde(default)]
    pub dry_run: bool,
}

impl PolicyChange {
    /// Whether the change removes `USING` or `WITH CHECK`: it needs the policy as it is.
    #[must_use]
    pub fn removes(&self) -> bool {
        matches!(self.using, Some(None)) || matches!(self.with_check, Some(None))
    }
}

/// A field that is present, `null` included, as `Some` (absent stays `None` by `default`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// ---- Statements ----

/// `"name"` with quotes doubled, after checking it is a name.
///
/// # Errors
///
/// Empty, longer than 63 bytes, or with a NUL character.
pub fn ident(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("a name is empty".into());
    }
    if name.len() > MAX_NAME {
        return Err(format!("{name:?} is longer than {MAX_NAME} bytes"));
    }
    if name.contains('\0') {
        return Err("a name has a NUL character".into());
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

fn qualified(engine: Engine, schema: &str, name: &str) -> Result<String, String> {
    match engine {
        Engine::Sqlite => ident(name),
        Engine::Postgres => Ok(format!("{}.{}", ident(schema)?, ident(name)?)),
    }
}

fn columns(names: &[String]) -> Result<String, String> {
    if names.is_empty() {
        return Err("name at least one column".into());
    }
    if names.len() > 32 {
        return Err("at most 32 columns".into());
    }
    Ok(names
        .iter()
        .map(|c| ident(c))
        .collect::<Result<Vec<_>, _>>()?
        .join(", "))
}

/// An expression in parentheses.
fn expression(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("an expression is empty".into());
    }
    if text.len() > MAX_EXPRESSION {
        return Err("an expression has at most 16 KiB".into());
    }
    if text.contains('\0') {
        return Err("an expression has a NUL character".into());
    }
    Ok(format!("({text})"))
}

/// A generated name from parts, at most 63 bytes (PostgreSQL's way: `<table>_<columns>_<suffix>`).
fn generated_name(table: &str, columns: &[String], suffix: &str) -> String {
    let mut name = format!("{table}_{}", columns.join("_"));
    let room = MAX_NAME - suffix.len() - 1;
    if name.len() > room {
        let mut end = room;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    format!("{name}_{suffix}")
}

/// The schema a statement is made in: `main` for SQLite, `public` by default for PostgreSQL.
///
/// # Errors
///
/// SQLite has no other schema.
pub fn schema_of(engine: Engine, schema: Option<&str>) -> Result<String, String> {
    match (engine, schema) {
        (Engine::Sqlite, None | Some("main")) => Ok("main".into()),
        (Engine::Sqlite, Some(_)) => Err("a SQLite database has the schema main only".into()),
        (Engine::Postgres, None) => Ok("public".into()),
        (Engine::Postgres, Some(s)) => Ok(s.to_owned()),
    }
}

/// `CREATE [UNIQUE] INDEX`.
///
/// # Errors
///
/// An invalid name, column, method or predicate.
pub fn create_index(engine: Engine, input: &IndexInput) -> Result<Vec<String>, String> {
    let schema = schema_of(engine, input.schema.as_deref())?;
    let name = input.name.clone().unwrap_or_else(|| {
        generated_name(
            &input.table,
            &input.columns,
            if input.unique { "key" } else { "idx" },
        )
    });
    let method = match (engine, input.method.as_deref()) {
        (_, None) => String::new(),
        (Engine::Sqlite, Some(_)) => return Err("SQLite indexes have no method".into()),
        (Engine::Postgres, Some(m @ ("btree" | "hash" | "gin" | "gist" | "spgist" | "brin"))) => {
            format!(" USING {m}")
        }
        (Engine::Postgres, Some(_)) => {
            return Err("method is btree, hash, gin, gist, spgist or brin".into());
        }
    };
    let predicate = input
        .predicate
        .as_deref()
        .map(expression)
        .transpose()?
        .map_or_else(String::new, |p| format!(" WHERE {p}"));
    Ok(vec![format!(
        "CREATE {}INDEX {} ON {}{method} ({}){predicate}",
        if input.unique { "UNIQUE " } else { "" },
        ident(&name)?,
        qualified(engine, &schema, &input.table)?,
        columns(&input.columns)?,
    )])
}

/// `ALTER INDEX … RENAME TO` (PostgreSQL).
///
/// # Errors
///
/// An invalid name.
pub fn rename_index(schema: &str, name: &str, new: &str) -> Result<Vec<String>, String> {
    Ok(vec![format!(
        "ALTER INDEX {} RENAME TO {}",
        qualified(Engine::Postgres, schema, name)?,
        ident(new)?
    )])
}

/// `DROP INDEX`.
///
/// # Errors
///
/// An invalid name.
pub fn drop_index(engine: Engine, schema: &str, name: &str) -> Result<Vec<String>, String> {
    Ok(vec![format!(
        "DROP INDEX {}",
        qualified(engine, schema, name)?
    )])
}

/// A referential action as SQL.
///
/// # Errors
///
/// Not one of the five actions.
pub fn action(action: Option<&str>) -> Result<&'static str, String> {
    Ok(match action.unwrap_or("no_action") {
        "no_action" => "NO ACTION",
        "restrict" => "RESTRICT",
        "cascade" => "CASCADE",
        "set_null" => "SET NULL",
        "set_default" => "SET DEFAULT",
        _ => {
            return Err(
                "an action is no_action, restrict, cascade, set_null or set_default".into(),
            );
        }
    })
}

/// `ADD CONSTRAINT … FOREIGN KEY` of a table (without the `ALTER TABLE`).
fn foreign_key_clause(
    schema: &str,
    name: &str,
    key: (&[String], &ForeignKeyReference),
    (on_delete, on_update): (Option<&str>, Option<&str>),
) -> Result<String, String> {
    let (from, to) = key;
    let target_schema = to.schema.as_deref().unwrap_or(schema);
    if !to.columns.is_empty() && to.columns.len() != from.len() {
        return Err("a foreign key refers to as many columns as it has".into());
    }
    let target_columns = if to.columns.is_empty() {
        String::new()
    } else {
        format!(" ({})", columns(&to.columns)?)
    };
    Ok(format!(
        "ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {}{target_columns} ON DELETE {} ON UPDATE {}",
        ident(name)?,
        columns(from)?,
        qualified(Engine::Postgres, target_schema, &to.table)?,
        action(on_delete)?,
        action(on_update)?,
    ))
}

/// `ALTER TABLE … ADD CONSTRAINT … FOREIGN KEY` (PostgreSQL).
///
/// # Errors
///
/// An invalid name, column or action.
pub fn add_foreign_key(input: &ForeignKeyInput) -> Result<Vec<String>, String> {
    let schema = schema_of(Engine::Postgres, input.schema.as_deref())?;
    let name = input
        .name
        .clone()
        .unwrap_or_else(|| generated_name(&input.table, &input.columns, "fkey"));
    Ok(vec![format!(
        "ALTER TABLE {} {}",
        qualified(Engine::Postgres, &schema, &input.table)?,
        foreign_key_clause(
            &schema,
            &name,
            (&input.columns, &input.references),
            (input.on_delete.as_deref(), input.on_update.as_deref()),
        )?
    )])
}

/// The foreign key `name` dropped and added with its new definition, in one statement.
///
/// # Errors
///
/// An invalid name, column or action.
pub fn alter_foreign_key(
    (schema, table, name): (&str, &str, &str),
    change: &ForeignKeyChange,
) -> Result<Vec<String>, String> {
    let new = change.name.as_deref().unwrap_or(name);
    Ok(vec![format!(
        "ALTER TABLE {} DROP CONSTRAINT {}, {}",
        qualified(Engine::Postgres, schema, table)?,
        ident(name)?,
        foreign_key_clause(
            schema,
            new,
            (&change.columns, &change.references),
            (change.on_delete.as_deref(), change.on_update.as_deref()),
        )?
    )])
}

/// `ALTER TABLE … DROP CONSTRAINT` (PostgreSQL).
///
/// # Errors
///
/// An invalid name.
pub fn drop_foreign_key(schema: &str, table: &str, name: &str) -> Result<Vec<String>, String> {
    Ok(vec![format!(
        "ALTER TABLE {} DROP CONSTRAINT {}",
        qualified(Engine::Postgres, schema, table)?,
        ident(name)?
    )])
}

/// `ALTER TABLE … ENABLE|DISABLE ROW LEVEL SECURITY` and `[NO] FORCE` (PostgreSQL).
///
/// # Errors
///
/// An invalid name.
pub fn row_security(
    schema: &str,
    table: &str,
    input: &RowSecurityInput,
) -> Result<Vec<String>, String> {
    let target = qualified(Engine::Postgres, schema, table)?;
    let mut out = vec![format!(
        "ALTER TABLE {target} {} ROW LEVEL SECURITY",
        if input.enabled { "ENABLE" } else { "DISABLE" }
    )];
    if let Some(forced) = input.forced {
        out.push(format!(
            "ALTER TABLE {target} {}FORCE ROW LEVEL SECURITY",
            if forced { "" } else { "NO " }
        ));
    }
    Ok(out)
}

/// A role in a policy: `PUBLIC`, `CURRENT_USER`, `SESSION_USER`, `CURRENT_ROLE` or a role name.
fn role(name: &str) -> Result<String, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "public" => "PUBLIC".into(),
        "current_user" => "CURRENT_USER".into(),
        "current_role" => "CURRENT_ROLE".into(),
        "session_user" => "SESSION_USER".into(),
        _ => ident(name)?,
    })
}

fn roles(names: &[String]) -> Result<String, String> {
    if names.is_empty() {
        return Ok("PUBLIC".into());
    }
    Ok(names
        .iter()
        .map(|r| role(r))
        .collect::<Result<Vec<_>, _>>()?
        .join(", "))
}

/// `CREATE POLICY` (PostgreSQL).
///
/// # Errors
///
/// An invalid name, command, role or expression, or an expression the command does not take.
pub fn create_policy(input: &PolicyInput) -> Result<Vec<String>, String> {
    let schema = schema_of(Engine::Postgres, input.schema.as_deref())?;
    let command = input.command.as_deref().unwrap_or("all");
    if !matches!(command, "all" | "select" | "insert" | "update" | "delete") {
        return Err("command is all, select, insert, update or delete".into());
    }
    if command == "insert" && input.using.is_some() {
        return Err("an insert policy has only with_check".into());
    }
    if matches!(command, "select" | "delete") && input.with_check.is_some() {
        return Err(format!("a {command} policy has only using"));
    }
    if input.using.is_none() && input.with_check.is_none() {
        return Err("a policy needs using or with_check".into());
    }
    let mut sql = format!(
        "CREATE POLICY {} ON {} AS {} FOR {} TO {}",
        ident(&input.name)?,
        qualified(Engine::Postgres, &schema, &input.table)?,
        if input.permissive.unwrap_or(true) {
            "PERMISSIVE"
        } else {
            "RESTRICTIVE"
        },
        command.to_ascii_uppercase(),
        roles(&input.roles)?,
    );
    if let Some(using) = &input.using {
        let _ = write!(sql, " USING {}", expression(using)?);
    }
    if let Some(check) = &input.with_check {
        let _ = write!(sql, " WITH CHECK {}", expression(check)?);
    }
    Ok(vec![sql])
}

/// `ALTER POLICY` (PostgreSQL): roles and expressions, then the new name. A change that removes
/// `USING` or `WITH CHECK` (`null`) needs the policy as the catalog has it (`current`): PostgreSQL
/// cannot remove an expression with `ALTER POLICY`, so the policy is dropped and created again
/// with its command, `permissive`, the (new) roles and name and the expressions that stay.
/// Removing an expression the policy does not have changes nothing.
///
/// # Errors
///
/// An invalid name, role or expression, nothing to change, a removal without `current`, or a
/// policy left with an expression its command does not take or with none at all.
pub fn alter_policy(
    (schema, table, name): (&str, &str, &str),
    change: &PolicyChange,
    current: Option<&Policy>,
) -> Result<Vec<String>, String> {
    if change.removes() {
        let Some(policy) = current else {
            return Err("removing using or with_check needs the policy as it is".into());
        };
        let removed = |field: &Option<Option<String>>, now: &Option<String>| {
            matches!(field, Some(None)) && now.is_some()
        };
        if removed(&change.using, &policy.using) || removed(&change.with_check, &policy.with_check)
        {
            return recreate_policy((schema, table, name), change, policy);
        }
    }
    let target = format!(
        "{} ON {}",
        ident(name)?,
        qualified(Engine::Postgres, schema, table)?
    );
    let mut out = Vec::new();
    let mut clauses = String::new();
    if let Some(names) = &change.roles {
        let _ = write!(clauses, " TO {}", roles(names)?);
    }
    if let Some(Some(using)) = &change.using {
        let _ = write!(clauses, " USING {}", expression(using)?);
    }
    if let Some(Some(check)) = &change.with_check {
        let _ = write!(clauses, " WITH CHECK {}", expression(check)?);
    }
    if !clauses.is_empty() {
        out.push(format!("ALTER POLICY {target}{clauses}"));
    }
    if let Some(new) = change.name.as_deref().filter(|n| *n != name) {
        out.push(format!("ALTER POLICY {target} RENAME TO {}", ident(new)?));
    }
    if out.is_empty() {
        return Err("nothing to change: give name, roles, using or with_check".into());
    }
    Ok(out)
}

/// `DROP POLICY` and `CREATE POLICY` of a policy that loses `USING` or `WITH CHECK`: the
/// command and `permissive` as they are, roles, name and expressions as changed.
fn recreate_policy(
    (schema, table, name): (&str, &str, &str),
    change: &PolicyChange,
    policy: &Policy,
) -> Result<Vec<String>, String> {
    let after = |field: &Option<Option<String>>, now: &Option<String>| match field {
        None => now.clone(),
        Some(value) => value.clone(),
    };
    let input = PolicyInput {
        schema: Some(schema.to_owned()),
        table: table.to_owned(),
        name: change.name.clone().unwrap_or_else(|| name.to_owned()),
        command: Some(policy.command.clone()),
        permissive: Some(policy.permissive),
        roles: change.roles.clone().unwrap_or_else(|| policy.roles.clone()),
        using: after(&change.using, &policy.using),
        with_check: after(&change.with_check, &policy.with_check),
        dry_run: change.dry_run,
    };
    if input.using.is_none() && input.with_check.is_none() {
        // A policy without expressions is refused, as `create_policy` refuses it.
        return Err(match policy.command.as_str() {
            "select" | "delete" => format!(
                "a {} policy needs using; drop the policy instead",
                policy.command
            ),
            "insert" => "an insert policy needs with_check; drop the policy instead".into(),
            other => format!(
                "a {other} policy keeps using or with_check; drop the policy to remove both"
            ),
        });
    }
    let mut out = drop_policy(schema, table, name)?;
    out.extend(create_policy(&input)?);
    Ok(out)
}

/// `DROP POLICY` (PostgreSQL).
///
/// # Errors
///
/// An invalid name.
pub fn drop_policy(schema: &str, table: &str, name: &str) -> Result<Vec<String>, String> {
    Ok(vec![format!(
        "DROP POLICY {} ON {}",
        ident(name)?,
        qualified(Engine::Postgres, schema, table)?
    )])
}

/// The statements as the console shows them: one per line, each ending in `;`.
#[must_use]
pub fn script(statements: &[String]) -> String {
    statements
        .iter()
        .map(|s| format!("{s};"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The statements as one PostgreSQL statement: itself, or a `DO` block around several (the
/// runner's editor call runs one statement in its transaction), quoted with a dollar tag the
/// statements do not contain.
#[must_use]
pub fn one_statement(statements: &[String]) -> String {
    if let [only] = statements {
        return only.clone();
    }
    let mut tag = "$opngw$".to_owned();
    let mut n = 0;
    while statements.iter().any(|s| s.contains(&tag)) {
        n += 1;
        tag = format!("$opngw{n}$");
    }
    let body = statements.iter().fold(String::new(), |mut body, s| {
        let _ = writeln!(body, "  {s};");
        body
    });
    format!("DO {tag}\nBEGIN\n{body}END\n{tag}")
}

// ---- PostgreSQL catalog ----

/// `'text'` as an SQL literal.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The catalog query of a schema (or one table of it): one row, one text column with a JSON
/// array of the tables, at most [`MAX_TABLES`] + 1 (the last one tells it was cut).
#[must_use]
pub fn postgres_query(schema: &str, table: Option<&str>) -> String {
    let filter = table.map_or_else(String::new, |t| format!(" AND c.relname = {}", literal(t)));
    format!(
        "WITH t AS (SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity, \
         c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = {schema} AND c.relkind IN ('r', 'v', 'm', 'f', 'p'){filter} \
         ORDER BY c.relname COLLATE \"C\" LIMIT {limit}) \
         SELECT COALESCE(json_agg(json_build_object(\
         'schema', t.nspname, 'name', t.relname, 'kind', t.relkind, \
         'rls_enabled', t.relrowsecurity, 'rls_forced', t.relforcerowsecurity, \
         'columns', (SELECT COALESCE(json_agg(json_build_object(\
           'name', a.attname, 'type', format_type(a.atttypid, a.atttypmod), \
           'nullable', NOT a.attnotnull, 'default', pg_get_expr(d.adbin, d.adrelid), \
           'identity', a.attidentity, 'generated', a.attgenerated, \
           'primary_key', EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = t.oid \
             AND i.indisprimary AND a.attnum = ANY (i.indkey))) ORDER BY a.attnum), '[]'::json) \
           FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid \
           AND d.adnum = a.attnum WHERE a.attrelid = t.oid AND a.attnum > 0 \
           AND NOT a.attisdropped), \
         'indexes', (SELECT COALESCE(json_agg(json_build_object(\
           'name', ic.relname, 'unique', i.indisunique, 'primary', i.indisprimary, \
           'columns', (SELECT json_agg(att.attname ORDER BY k.ord) \
             FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) \
             LEFT JOIN pg_attribute att ON att.attrelid = i.indrelid AND att.attnum = k.attnum \
             AND k.attnum > 0 WHERE k.ord <= i.indnkeyatts), \
           'predicate', pg_get_expr(i.indpred, i.indrelid), 'method', am.amname, \
           'definition', pg_get_indexdef(i.indexrelid)) ORDER BY ic.relname COLLATE \"C\"), '[]'::json) \
           FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid \
           JOIN pg_am am ON am.oid = ic.relam WHERE i.indrelid = t.oid), \
         'foreign_keys', (SELECT COALESCE(json_agg(json_build_object(\
           'name', con.conname, \
           'columns', (SELECT json_agg(att.attname ORDER BY k.ord) \
             FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) \
             JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = k.attnum), \
           'references_schema', fn.nspname, 'references_table', fc.relname, \
           'references_columns', (SELECT json_agg(att.attname ORDER BY k.ord) \
             FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord) \
             JOIN pg_attribute att ON att.attrelid = con.confrelid AND att.attnum = k.attnum), \
           'on_delete', con.confdeltype, 'on_update', con.confupdtype, \
           'definition', pg_get_constraintdef(con.oid)) ORDER BY con.conname COLLATE \"C\"), '[]'::json) \
           FROM pg_constraint con JOIN pg_class fc ON fc.oid = con.confrelid \
           JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
           WHERE con.conrelid = t.oid AND con.contype = 'f'), \
         'policies', (SELECT COALESCE(json_agg(json_build_object(\
           'name', p.polname, 'command', p.polcmd, 'permissive', p.polpermissive, \
           'roles', (SELECT json_agg(CASE WHEN r.oid = 0 THEN 'public' \
             ELSE pg_get_userbyid(r.oid)::text END ORDER BY r.ord) \
             FROM unnest(p.polroles) WITH ORDINALITY AS r(oid, ord)), \
           'using', pg_get_expr(p.polqual, p.polrelid), \
           'with_check', pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname COLLATE \"C\"), '[]'::json) \
           FROM pg_policy p WHERE p.polrelid = t.oid)\
         ) ORDER BY t.relname COLLATE \"C\"), '[]'::json)::text FROM t",
        schema = literal(schema),
        limit = MAX_TABLES + 1,
    )
}

#[derive(Deserialize)]
struct RawTable {
    schema: String,
    name: String,
    kind: String,
    rls_enabled: bool,
    rls_forced: bool,
    columns: Vec<RawColumn>,
    indexes: Vec<RawIndex>,
    foreign_keys: Vec<RawForeignKey>,
    policies: Vec<RawPolicy>,
}

#[derive(Deserialize)]
struct RawColumn {
    name: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    nullable: bool,
    default: Option<String>,
    identity: Option<String>,
    generated: Option<String>,
    primary_key: bool,
}

#[derive(Deserialize)]
struct RawIndex {
    name: String,
    unique: bool,
    primary: bool,
    columns: Option<Vec<Option<String>>>,
    predicate: Option<String>,
    method: Option<String>,
    definition: Option<String>,
}

#[derive(Deserialize)]
struct RawForeignKey {
    name: String,
    columns: Option<Vec<String>>,
    references_schema: String,
    references_table: String,
    references_columns: Option<Vec<String>>,
    on_delete: String,
    on_update: String,
    definition: Option<String>,
}

#[derive(Deserialize)]
struct RawPolicy {
    name: String,
    command: String,
    permissive: bool,
    roles: Option<Vec<String>>,
    using: Option<String>,
    with_check: Option<String>,
}

/// A table kind from `relkind`.
#[must_use]
pub fn relkind(kind: &str) -> &'static str {
    match kind {
        "v" => "view",
        "m" => "materialized_view",
        "f" => "foreign_table",
        "p" => "partitioned_table",
        _ => "table",
    }
}

/// A referential action from `confdeltype`/`confupdtype` or SQLite's `on_delete`.
#[must_use]
pub fn action_name(code: &str) -> &'static str {
    match code.to_ascii_uppercase().as_str() {
        "R" | "RESTRICT" => "restrict",
        "C" | "CASCADE" => "cascade",
        "N" | "SET NULL" => "set_null",
        "D" | "SET DEFAULT" => "set_default",
        _ => "no_action",
    }
}

fn command_name(code: &str) -> &'static str {
    match code {
        "r" => "select",
        "a" => "insert",
        "w" => "update",
        "d" => "delete",
        _ => "all",
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty())
}

/// The tables of [`postgres_query`]'s answer, and whether there were more than
/// [`MAX_TABLES`].
///
/// # Errors
///
/// The answer is not the query's JSON.
pub fn postgres_tables(json: &str) -> Result<(Vec<SchemaTable>, bool), String> {
    let raw: Vec<RawTable> =
        serde_json::from_str(json).map_err(|e| format!("unexpected catalog answer: {e}"))?;
    let truncated = raw.len() > MAX_TABLES;
    let tables = raw
        .into_iter()
        .take(MAX_TABLES)
        .map(|t| SchemaTable {
            schema: t.schema,
            name: t.name,
            kind: relkind(&t.kind).to_owned(),
            columns: t
                .columns
                .into_iter()
                .map(|c| SchemaColumn {
                    name: c.name,
                    kind: c.kind,
                    nullable: c.nullable,
                    default: c.default,
                    primary_key: c.primary_key,
                    identity: non_empty(c.identity)
                        .map(|i| if i == "a" { "always" } else { "by_default" }.to_owned()),
                    generated: non_empty(c.generated).map(|_| "stored".to_owned()),
                })
                .collect(),
            indexes: t
                .indexes
                .into_iter()
                .map(|i| SchemaIndex {
                    name: i.name,
                    columns: i.columns.unwrap_or_default(),
                    unique: i.unique,
                    primary: i.primary,
                    predicate: i.predicate,
                    method: i.method,
                    definition: i.definition,
                })
                .collect(),
            foreign_keys: t
                .foreign_keys
                .into_iter()
                .map(|f| ForeignKey {
                    name: Some(f.name),
                    columns: f.columns.unwrap_or_default(),
                    references: ForeignKeyTarget {
                        schema: f.references_schema,
                        table: f.references_table,
                        columns: f.references_columns.unwrap_or_default(),
                    },
                    on_delete: action_name(&f.on_delete).to_owned(),
                    on_update: action_name(&f.on_update).to_owned(),
                    definition: f.definition,
                })
                .collect(),
            row_security: Some(RowSecurity {
                enabled: t.rls_enabled,
                forced: t.rls_forced,
            }),
            policies: t
                .policies
                .into_iter()
                .map(|p| Policy {
                    name: p.name,
                    command: command_name(&p.command).to_owned(),
                    permissive: p.permissive,
                    roles: p.roles.unwrap_or_default(),
                    using: p.using,
                    with_check: p.with_check,
                })
                .collect(),
        })
        .collect();
    Ok((tables, truncated))
}

// ---- SQLite catalog ----

/// The `WHERE` of a `CREATE INDEX` statement (a partial index), if any: after the last `WHERE`
/// keyword outside quotes and parentheses.
#[must_use]
pub fn index_predicate(sql: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    let mut found = None;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if bytes.get(i + 1) == Some(&quote) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    i += 1;
                }
            }
            b'[' => {
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'w' | b'W'
                if depth == 0
                    && sql
                        .get(i..i + 5)
                        .is_some_and(|w| w.eq_ignore_ascii_case("where"))
                    && (i == 0 || !is_word(bytes[i - 1]))
                    && bytes.get(i + 5).is_none_or(|b| !is_word(*b)) =>
            {
                found = Some(i + 5);
            }
            _ => {}
        }
        i += 1;
    }
    found
        .and_then(|start| sql.get(start..))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
}

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn text(row: &[Value], index: usize) -> Option<String> {
    match row.get(index)? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn int(row: &[Value], index: usize) -> i64 {
    row.get(index).and_then(Value::as_i64).unwrap_or(0)
}

/// Rows of a `PRAGMA`'s answer.
pub type Rows = [Vec<Value>];
/// The `index_info` rows and the `CREATE INDEX` statement of an index by name.
pub type IndexInfo<'a> = dyn Fn(&str) -> (Vec<Vec<Value>>, Option<String>) + 'a;

/// A SQLite table from its `sqlite_schema` entry and the rows of `PRAGMA table_xinfo`,
/// `foreign_key_list` and `index_list`, with `index_info` rows and `sql` per index name.
#[must_use]
pub fn sqlite_table(
    (name, kind): (&str, &str),
    (xinfo, foreign_keys, index_list): (&Rows, &Rows, &Rows),
    index_info: &IndexInfo<'_>,
) -> SchemaTable {
    // table_xinfo: cid, name, type, notnull, dflt_value, pk, hidden (2 virtual, 3 stored).
    let columns = xinfo
        .iter()
        .filter(|c| !matches!(int(c, 6), 1))
        .map(|c| SchemaColumn {
            name: text(c, 1).unwrap_or_default(),
            kind: text(c, 2).filter(|t| !t.is_empty()),
            nullable: int(c, 3) == 0,
            default: text(c, 4),
            primary_key: int(c, 5) > 0,
            identity: None,
            generated: match int(c, 6) {
                2 => Some("virtual".into()),
                3 => Some("stored".into()),
                _ => None,
            },
        })
        .collect();
    // foreign_key_list: id, seq, table, from, to, on_update, on_delete, match.
    let mut keys: Vec<(i64, ForeignKey)> = Vec::new();
    for row in foreign_keys {
        let id = int(row, 0);
        let position = keys.iter().position(|(k, _)| *k == id).unwrap_or_else(|| {
            keys.push((
                id,
                ForeignKey {
                    name: None,
                    columns: Vec::new(),
                    references: ForeignKeyTarget {
                        schema: "main".into(),
                        table: text(row, 2).unwrap_or_default(),
                        columns: Vec::new(),
                    },
                    on_delete: action_name(&text(row, 6).unwrap_or_default()).to_owned(),
                    on_update: action_name(&text(row, 5).unwrap_or_default()).to_owned(),
                    definition: None,
                },
            ));
            keys.len() - 1
        });
        let key = &mut keys[position].1;
        key.columns.push(text(row, 3).unwrap_or_default());
        if let Some(to) = text(row, 4) {
            key.references.columns.push(to);
        }
    }
    keys.sort_by_key(|(id, _)| *id);
    // index_list: seq, name, unique, origin, partial.
    let mut indexes: Vec<SchemaIndex> = index_list
        .iter()
        .filter_map(|row| {
            let index = text(row, 1)?;
            let (info, sql) = index_info(&index);
            Some(SchemaIndex {
                // index_info: seqno, cid, name (NULL for an expression).
                columns: info.iter().map(|r| text(r, 2)).collect(),
                unique: int(row, 2) != 0,
                primary: text(row, 3).as_deref() == Some("pk"),
                predicate: (int(row, 4) != 0)
                    .then(|| sql.as_deref().and_then(index_predicate))
                    .flatten(),
                method: None,
                definition: sql,
                name: index,
            })
        })
        .collect();
    indexes.sort_by(|a, b| a.name.cmp(&b.name));
    SchemaTable {
        schema: "main".into(),
        name: name.to_owned(),
        kind: kind.to_owned(),
        columns,
        indexes,
        foreign_keys: keys.into_iter().map(|(_, k)| k).collect(),
        row_security: None,
        policies: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
