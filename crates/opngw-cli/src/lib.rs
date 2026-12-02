//! opngw command-line tool (PLAN §3.1): declarative configuration of a tenant (ADR-0033) with a
//! management token (ADR-0034).
//!
//! ```text
//! export OPNGW_URL=https://api.example.com OPNGW_TOKEN=opngw_pat_…
//! opngw config export -o opngw.yaml
//! opngw config apply -f opngw.yaml --dry-run
//! opngw config apply -f opngw.yaml --deploy
//! opngw audit export -o audit.jsonl
//! opngw audit verify -f audit.jsonl --public-key <base64>
//! opngw app validate -f opngw.yaml
//! opngw app import https://github.com/acme/shop --token-file token.txt
//! opngw app push -f opngw.yaml
//! printf %s "$DATABASE_URL" | opngw app secret set shop production database-url
//! opngw app deploy shop --environment production --image api=ghcr.io/acme/api@sha256:… --wait
//! opngw registry login registry.example.com
//! ```

mod app;
pub mod client;
pub mod node;
mod registry;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use http::{Method, StatusCode};
use serde::Deserialize;

pub use client::Client;
pub use node::Node;

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid arguments or help/version output (printed by clap).
    #[error(transparent)]
    Args(#[from] clap::Error),
    /// Missing or invalid settings.
    #[error("{0}")]
    Usage(String),
    /// A file could not be read or written.
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    /// A configuration file is not valid YAML or JSON.
    #[error("{0}")]
    Document(String),
    /// The server could not be reached.
    #[error("{0}")]
    Http(String),
    /// The server rejected the request.
    #[error("{1} (HTTP {code})", code = .0.as_u16())]
    Api(StatusCode, String),
    /// An audit export does not verify.
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Parser)]
#[command(name = "opngw", version = opngw_core::VERSION, about = "opngw command-line tool")]
struct Cli {
    /// Management API of the installation, e.g. `https://api.example.com`.
    #[arg(long, env = "OPNGW_URL", global = true)]
    url: Option<String>,
    /// Management token (`opngw_pat_…`); prefer the environment variable.
    #[arg(long, env = "OPNGW_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    /// Additional CA certificates (PEM) for the server certificate.
    #[arg(long, env = "OPNGW_CA_FILE", global = true)]
    ca_file: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Declarative configuration of the token's tenant.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Audit log of the token's tenant: export and offline verification.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Applications hosted on opngw (PLAN §6.9).
    #[command(subcommand)]
    App(AppCommand),
    /// Image registry of the organizations: sign the docker CLI in and out (ADR-0077).
    #[command(subcommand)]
    Registry(RegistryCommand),
}

#[derive(Debug, Subcommand)]
enum RegistryCommand {
    /// Sign the docker CLI in with a login confirmed in the browser; only a revocable refresh
    /// token is kept (in the docker credential helper, else `~/.docker/config.json`).
    Login {
        /// Registry host, e.g. `registry.example.com`.
        #[arg(env = "OPNGW_REGISTRY_HOST")]
        host: String,
        /// Only print the address to open.
        #[arg(long)]
        no_browser: bool,
        /// Configuration directory of the docker CLI (default `~/.docker`).
        #[arg(long, env = "DOCKER_CONFIG")]
        docker_config: Option<PathBuf>,
    },
    /// Revoke the login and remove it from the docker CLI.
    Logout {
        /// Registry host, e.g. `registry.example.com`.
        #[arg(env = "OPNGW_REGISTRY_HOST")]
        host: String,
        /// Configuration directory of the docker CLI (default `~/.docker`).
        #[arg(long, env = "DOCKER_CONFIG")]
        docker_config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AppCommand {
    /// Check an application manifest (`opngw.yaml`) and report every problem with its line and
    /// column. Needs no server.
    Validate {
        /// Manifest file.
        #[arg(short, long, default_value = "opngw.yaml")]
        file: PathBuf,
    },
    /// Store the manifest: create the application named in it, or replace its manifest.
    Push {
        /// Manifest file.
        #[arg(short, long, default_value = "opngw.yaml")]
        file: PathBuf,
    },
    /// Create an application from a GitHub repository: reads its `opngw.yaml` and connects the
    /// repository, so deployments build the components from source.
    Import {
        /// HTTPS URL, e.g. `https://github.com/acme/shop`.
        repository: String,
        #[arg(long, default_value = "main")]
        branch: String,
        /// Directory of `opngw.yaml` inside the repository.
        #[arg(long, default_value = "")]
        path: String,
        /// File with a token for a private repository (read access to contents).
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Secrets of an application (write-only).
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Deploy the stored manifest to an environment.
    Deploy {
        /// Application name.
        application: String,
        /// Environment from the manifest.
        #[arg(short, long, default_value = "production")]
        environment: String,
        /// Image of a component as `component=registry/name@sha256:…`; repeat per component.
        #[arg(long = "image")]
        images: Vec<String>,
        /// Follow the deployment until it is live (exit 1 if it fails).
        #[arg(long)]
        wait: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SecretCommand {
    /// Set a secret from standard input or a file.
    Set {
        /// Application name.
        application: String,
        /// Environment from the manifest.
        environment: String,
        /// Secret name the manifest references.
        name: String,
        /// Read the value from this file instead of standard input.
        #[arg(long)]
        from_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Write the tenant's audit records with their hashes as JSON Lines (to stdout without
    /// `--output`).
    Export {
        /// File to write.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify an audit export offline: record hashes, the chain (whole-log exports) and the signed
    /// checkpoints. Needs no server.
    Verify {
        /// Export file (JSON Lines).
        #[arg(short, long)]
        file: PathBuf,
        /// Public key (base64) of the control plane to trust; defaults to the key in the file.
        #[arg(long)]
        public_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Write the tenant's draft as YAML (to stdout without `--output`).
    Export {
        /// File to write.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Make the draft match a YAML or JSON file; sections the file leaves out stay as they are.
    Apply {
        /// Configuration file.
        #[arg(short, long)]
        file: PathBuf,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
        /// Deploy the draft afterwards (needs the `config:deploy` scope).
        #[arg(long, conflicts_with = "dry_run")]
        deploy: bool,
    },
}

/// Changes of one kind of object.
#[derive(Debug, Deserialize)]
struct Changes {
    added: u64,
    changed: u64,
    removed: u64,
}

/// Changes per kind of object.
#[derive(Debug, Deserialize)]
struct DraftChanges {
    pools: Changes,
    apis: Changes,
    routes: Changes,
    rules: Changes,
    lists: Changes,
    waf: Changes,
}

impl DraftChanges {
    fn kinds(&self) -> [(&'static str, &Changes); 6] {
        [
            ("pools", &self.pools),
            ("apis", &self.apis),
            ("routes", &self.routes),
            ("rules", &self.rules),
            ("lists", &self.lists),
            ("waf", &self.waf),
        ]
    }

    fn any(&self) -> bool {
        self.kinds()
            .iter()
            .any(|(_, c)| c.added + c.changed + c.removed > 0)
    }
}

#[derive(Debug, Deserialize)]
struct ApplyResult {
    changes: DraftChanges,
}

#[derive(Debug, Deserialize)]
struct Pending {
    #[serde(flatten)]
    changes: DraftChanges,
    deployed_revision: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Deployed {
    deployment: Revision,
}

#[derive(Debug, Deserialize)]
struct Revision {
    revision: i64,
}

#[derive(Debug, Deserialize)]
struct TokenInfo {
    tenant_id: String,
}

/// The command line definition (checks of documented commands).
#[must_use]
pub fn command() -> clap::Command {
    <Cli as clap::CommandFactory>::command()
}

/// Runs the command line `args` (including the program name); output goes to `out`.
///
/// # Errors
///
/// Returns why the command failed; [`Error::Args`] also carries help and version output.
pub async fn run<I, T>(args: I, out: &mut dyn Write) -> Result<(), Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args)?;
    if let Command::Audit(AuditCommand::Verify { file, public_key }) = &cli.command {
        return verify_audit(file, public_key.as_deref(), out);
    }
    if let Command::App(AppCommand::Validate { file }) = &cli.command {
        return validate_manifest(file, out);
    }
    if let Command::Registry(command) = cli.command {
        let ca_file = cli.ca_file.as_deref();
        return match command {
            RegistryCommand::Login {
                host,
                no_browser,
                docker_config,
            } => {
                let dir = registry::docker_dir(docker_config)?;
                registry::login(
                    &registry::Target::parse(&host)?,
                    !no_browser,
                    &dir,
                    ca_file,
                    out,
                )
                .await
            }
            RegistryCommand::Logout {
                host,
                docker_config,
            } => {
                let dir = registry::docker_dir(docker_config)?;
                registry::logout(&registry::Target::parse(&host)?, &dir, ca_file, out).await
            }
        };
    }
    let url = cli
        .url
        .ok_or_else(|| Error::Usage("set OPNGW_URL or --url".into()))?;
    let token = cli
        .token
        .ok_or_else(|| Error::Usage("set OPNGW_TOKEN (a management token)".into()))?;
    let client = Client::new(&url, &token, cli.ca_file.as_deref())?;
    let tenant = client
        .call::<TokenInfo>(Method::GET, "/token", None::<&()>)
        .await?
        .tenant_id;
    let command = match cli.command {
        Command::Config(command) => command,
        Command::Audit(AuditCommand::Export { output }) => {
            let lines = client
                .text(&format!("/tenants/{tenant}/audit/export"))
                .await?;
            return save(output.as_deref(), &lines, out);
        }
        Command::App(command) => return app::run(&client, &tenant, command, out).await,
        Command::Audit(AuditCommand::Verify { .. }) | Command::Registry(_) => {
            unreachable!("handled above")
        }
    };
    let path = format!("/tenants/{tenant}/config");
    match command {
        ConfigCommand::Export { output } => {
            let document: Node = client.call(Method::GET, &path, None::<&()>).await?;
            let yaml =
                serde_saphyr::to_string(&document).map_err(|e| Error::Document(e.to_string()))?;
            save(output.as_deref(), &yaml, out)?;
        }
        ConfigCommand::Apply {
            file,
            dry_run,
            deploy,
        } => {
            let document = read_document(&file)?;
            let query = if dry_run { "?dry_run=true" } else { "" };
            let result: ApplyResult = client
                .call(Method::PUT, &format!("{path}{query}"), Some(&document))
                .await?;
            report(out, &result.changes, dry_run)?;
            if deploy {
                deploy_draft(&client, &tenant, out).await?;
            }
        }
    }
    Ok(())
}

/// Writes `text` to `file`, or to `out` without one.
fn save(file: Option<&Path>, text: &str, out: &mut dyn Write) -> Result<(), Error> {
    match file {
        Some(file) => {
            std::fs::write(file, text).map_err(|e| Error::Io(file.display().to_string(), e))
        }
        None => write(out, text),
    }
}

/// Verifies an audit export file and reports the result.
fn verify_audit(file: &Path, public_key: Option<&str>, out: &mut dyn Write) -> Result<(), Error> {
    use opngw_core::audit::ExportScope;
    let text =
        std::fs::read_to_string(file).map_err(|e| Error::Io(file.display().to_string(), e))?;
    let result =
        opngw_core::audit::verify_export(text.lines(), public_key).map_err(Error::Document)?;
    if let Some(problem) = result.problem {
        return Err(Error::Invalid(format!("{}: {problem}", file.display())));
    }
    let covers = match result.scope {
        ExportScope::Platform => "the whole log: chain and checkpoints intact",
        ExportScope::Organization | ExportScope::Tenant => {
            "every record matches its hash (the chain links across tenants; verify a whole-log export for it)"
        }
    };
    let mut text = format!(
        "{} records, {} checkpoints – {covers}.\n",
        result.records, result.checkpoints
    );
    if public_key.is_none() && result.checkpoints > 0 {
        text.push_str(
            "Note: the checkpoint key was taken from the file; pass --public-key to pin it.\n",
        );
    }
    write(out, &text)
}

fn validate_manifest(file: &Path, out: &mut dyn Write) -> Result<(), Error> {
    let text =
        std::fs::read_to_string(file).map_err(|e| Error::Io(file.display().to_string(), e))?;
    match opngw_core::manifest::parse(&text) {
        Ok(manifest) => {
            let components: Vec<String> = manifest
                .components
                .iter()
                .map(|c| format!("{} ({})", c.name, c.kind.as_str()))
                .collect();
            let environments: Vec<&str> = manifest
                .environments
                .iter()
                .map(|e| e.name.as_str())
                .collect();
            write(
                out,
                &format!(
                    "{}: application {} is valid\n  components: {}\n  environments: {}\n",
                    file.display(),
                    manifest.name,
                    components.join(", "),
                    environments.join(", ")
                ),
            )
        }
        Err(problems) => {
            for problem in &problems {
                write(out, &format!("{}:{problem}\n", file.display()))?;
            }
            Err(Error::Invalid(format!(
                "{}: {} problem{}",
                file.display(),
                problems.len(),
                if problems.len() == 1 { "" } else { "s" }
            )))
        }
    }
}

fn write(out: &mut dyn Write, text: &str) -> Result<(), Error> {
    out.write_all(text.as_bytes())
        .map_err(|e| Error::Io("output".into(), e))
}

/// Prints the changes per kind.
fn report(out: &mut dyn Write, changes: &DraftChanges, dry_run: bool) -> Result<(), Error> {
    if !changes.any() {
        return write(out, "The draft already matches the file.\n");
    }
    let mut lines = vec![format!(
        "{:<8}{:>8}{:>8}{:>8}",
        "", "added", "changed", "removed"
    )];
    lines.extend(
        changes
            .kinds()
            .iter()
            .map(|(kind, c)| format!("{kind:<8}{:>8}{:>8}{:>8}", c.added, c.changed, c.removed)),
    );
    lines.push(
        if dry_run {
            "Dry run: nothing was changed."
        } else {
            "Applied to the draft."
        }
        .to_owned(),
    );
    let text = lines.join("\n") + "\n";
    write(out, &text)
}

/// Deploys the draft if it differs from the newest deployment.
async fn deploy_draft(client: &Client, tenant: &str, out: &mut dyn Write) -> Result<(), Error> {
    let pending: Pending = client
        .call(
            Method::GET,
            &format!("/tenants/{tenant}/changes"),
            None::<&()>,
        )
        .await?;
    if !pending.changes.any() {
        return match pending.deployed_revision {
            Some(revision) => write(
                out,
                &format!("Nothing to deploy: revision #{revision} is current.\n"),
            ),
            None => write(out, "Nothing to deploy.\n"),
        };
    }
    let deployed: Deployed = client
        .call(
            Method::POST,
            &format!("/tenants/{tenant}/deployments"),
            None::<&()>,
        )
        .await?;
    write(
        out,
        &format!("Deployed revision #{}.\n", deployed.deployment.revision),
    )
}

/// Parses a YAML or JSON file (by extension; YAML otherwise).
fn parse(path: &Path) -> Result<Node, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Error::Io(path.display().to_string(), e))?;
    let json = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if json {
        serde_json::from_str(&text).map_err(|e| Error::Document(format!("{}: {e}", path.display())))
    } else {
        node::from_yaml(&text).map_err(|e| Error::Document(format!("{}: {e}", path.display())))
    }
}

/// Reads a configuration file. A `schema` with `file` instead of `document` names an OpenAPI
/// document next to the configuration file, which is read and sent in its place.
fn read_document(path: &Path) -> Result<Node, Error> {
    let mut document = parse(path)?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let Some(apis) = document.get_mut("apis") else {
        return Ok(document);
    };
    for api in apis.items_mut() {
        if let Some(schema) = api.get_mut("schema") {
            inline(schema, dir)?;
        }
        if let Some(versions) = api.get_mut("versions") {
            for version in versions.items_mut() {
                if let Some(schema) = version.get_mut("schema") {
                    inline(schema, dir)?;
                }
            }
        }
    }
    Ok(document)
}

/// Replaces `file: <path>` of a schema with the document it names.
fn inline(schema: &mut Node, dir: &Path) -> Result<(), Error> {
    let Node::Map(entries) = schema else {
        return Ok(());
    };
    let Some(index) = entries.iter().position(|(k, _)| k == "file") else {
        return Ok(());
    };
    if entries.iter().any(|(k, _)| k == "document") {
        return Err(Error::Document(
            "a schema has either `file` or `document`".into(),
        ));
    }
    let Node::Str(file) = &entries[index].1 else {
        return Err(Error::Document("schema `file` must be a path".into()));
    };
    let document = parse(&dir.join(file))?;
    entries[index] = ("document".into(), document);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_files_are_inlined() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("openapi")).unwrap();
        std::fs::write(
            dir.join("openapi/shop.yaml"),
            "openapi: 3.1.0\npaths:\n  /items:\n    get:\n      responses:\n        200:\n          description: ok\n",
        )
        .unwrap();
        let config = dir.join("opngw.yaml");
        std::fs::write(
            &config,
            "format: 1\napis:\n  - name: Shop\n    versions:\n      - name: 1\n        status: stable\n        schema: { mode: block, file: openapi/shop.yaml }\n",
        )
        .unwrap();
        let document = read_document(&config).unwrap();
        let json = serde_json::to_value(&document).unwrap();
        let schema = &json["apis"][0]["versions"][0]["schema"];
        assert_eq!(schema["mode"], "block");
        assert!(schema.get("file").is_none());
        assert_eq!(
            schema["document"]["paths"]["/items"]["get"]["responses"]["200"]["description"],
            "ok"
        );
        std::fs::write(
            &config,
            "format: 1\napis:\n  - name: Shop\n    schema: { mode: block, file: missing.yaml }\n",
        )
        .unwrap();
        assert!(matches!(read_document(&config), Err(Error::Io(..))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn validates_manifests_offline() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-app-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("opngw.yaml");
        let path = file.to_str().unwrap();
        std::fs::write(
            &file,
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    preset: nextjs\n",
        )
        .unwrap();
        let mut out = Vec::new();
        run(["opngw", "app", "validate", "-f", path], &mut out)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("application shop is valid"), "{text}");
        assert!(text.contains("web (application)"), "{text}");

        std::fs::write(
            &file,
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n",
        )
        .unwrap();
        let mut out = Vec::new();
        let result = run(["opngw", "app", "validate", "-f", path], &mut out).await;
        assert!(matches!(result, Err(Error::Invalid(ref m)) if m.ends_with("2 problems")));
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(&format!("{path}:5:5: components.web: set build")),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
