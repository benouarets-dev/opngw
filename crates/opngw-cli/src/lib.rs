//! opngw command-line tool (PLAN §3.1, ADR-0089): one developer CLI. People sign in through the
//! browser (`opngw login`); pipelines use a management token (ADR-0034, `OPNGW_TOKEN`), which wins
//! over the stored login.
//!
//! ```text
//! opngw login --server https://console.example.com
//! opngw whoami
//! opngw switch --tenant acme/staging
//! opngw registry setup registry.example.com     # docker push signs in through the browser
//! opngw registry repos
//! opngw registry tags shop/api
//! opngw registry delete shop/api@sha256:…
//! opngw logout
//!
//! opngw link                                     # bind this directory to an application
//! opngw env ls
//! opngw env add SMTP_PASSWORD --env production   # value from stdin or a hidden prompt
//! opngw env pull                                 # variables into .env.local
//! opngw deploy --prod --wait                     # pushes a changed opngw.yaml first
//! opngw logs --follow --since 1h
//! opngw logs --build
//! opngw unlink
//!
//! export OPNGW_URL=https://console.example.com OPNGW_TOKEN=opngw_pat_…   # pipelines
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
#[cfg(test)]
mod command_tests;
pub mod credential_helper;
mod deploy;
mod device;
mod env;
mod login;
mod logs;
pub mod node;
mod profile;
mod project;
mod registry;
#[cfg(test)]
mod testing;

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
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
    /// Address of the installation (console or management API), e.g.
    /// `https://console.example.com`; with `OPNGW_TOKEN` in pipelines.
    #[arg(long, env = "OPNGW_URL", global = true)]
    url: Option<String>,
    /// Management token (`opngw_pat_…`) for pipelines; wins over `opngw login`. Prefer the
    /// environment variable.
    #[arg(long, env = "OPNGW_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    /// Tenant to act on (id, slug or `<organization>/<tenant>`) instead of the one chosen with
    /// `opngw switch`.
    #[arg(long, env = "OPNGW_TENANT", global = true)]
    tenant: Option<String>,
    /// Additional CA certificates (PEM) for the server certificate.
    #[arg(long, env = "OPNGW_CA_FILE", global = true)]
    ca_file: Option<String>,
    /// Directory of opngw's own configuration (default `~/.config/opngw`).
    #[arg(long, env = "OPNGW_CONFIG_DIR", global = true, hide = true)]
    config_dir: Option<PathBuf>,
    /// Directory to act on instead of the current one (`link`, `deploy`, `logs`, `env`).
    #[arg(long, global = true)]
    cwd: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign in through the browser: confirm a code in the console; the login is remembered.
    Login {
        /// Address of the console, e.g. `https://console.example.com` (remembered).
        #[arg(long)]
        server: Option<String>,
        /// Only print the address to open.
        #[arg(long)]
        no_browser: bool,
    },
    /// End the login and forget it.
    Logout,
    /// Show who is signed in and the organization and tenant commands act on.
    Whoami,
    /// Choose the organization and tenant commands act on: `--tenant <id|slug>`, or from a list.
    Switch,
    /// Declarative configuration of the tenant.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Audit log of the tenant: export and offline verification.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Applications hosted on opngw (PLAN §6.9).
    #[command(subcommand)]
    App(AppCommand),
    /// Image registry of the organization (ADR-0077): docker sign-in, repositories and tags.
    #[command(subcommand)]
    Registry(RegistryCommand),
    /// Bind this directory to an application (`.opngw/project.json`); `deploy`, `logs` and `env`
    /// then act on it.
    Link {
        /// Application name or id; else the one named in `./opngw.yaml`, or chosen from a list.
        #[arg(long)]
        app: Option<String>,
        /// Do not ask: link the application of `./opngw.yaml`, creating it if needed.
        #[arg(long, short)]
        yes: bool,
        /// Print the link as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove the link of this directory.
    Unlink,
    /// Deploy the linked application; a changed `./opngw.yaml` is stored first.
    Deploy {
        /// Application name or id instead of the link.
        #[arg(long)]
        app: Option<String>,
        /// Environment from the manifest (default: its first).
        #[arg(long = "env", short = 'e', visible_alias = "environment")]
        environment: Option<String>,
        /// Deploy to the environment `production`.
        #[arg(long, conflicts_with = "environment")]
        prod: bool,
        /// Image of a component as `component=registry/name@sha256:…`; repeat per component.
        #[arg(long = "image")]
        images: Vec<String>,
        /// Follow the deployment until it is live and print its addresses (exit 1 if it fails).
        #[arg(long)]
        wait: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Output of the linked application's containers, or the build output of its newest
    /// deployment.
    Logs {
        /// Application name or id instead of the link.
        #[arg(long)]
        app: Option<String>,
        /// Environment from the manifest (default: its first).
        #[arg(long = "env", short = 'e', visible_alias = "environment")]
        environment: Option<String>,
        /// Only this component (default: all).
        #[arg(long, short)]
        component: Option<String>,
        /// Keep showing new lines (a running build until it ends).
        #[arg(long, short)]
        follow: bool,
        /// Only lines newer than this, e.g. `30s`, `15m`, `1h`, `2d`.
        #[arg(long)]
        since: Option<String>,
        /// Build output of the environment's newest deployment.
        #[arg(long)]
        build: bool,
        /// Lines per container to read (at most 1000).
        #[arg(long, default_value_t = 200)]
        tail: u32,
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
    },
    /// Secrets and variables of the linked application, per environment.
    #[command(subcommand)]
    Env(EnvCommand),
}

/// Which application and environment `opngw env` acts on.
#[derive(Debug, clap::Args)]
pub(crate) struct EnvScope {
    /// Application name or id instead of the link.
    #[arg(long)]
    app: Option<String>,
    /// Environment from the manifest (default: its first).
    #[arg(long = "env", short = 'e', visible_alias = "environment")]
    environment: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnvCommand {
    /// List the secrets and variables the environment needs, and which are set (no secret
    /// values).
    #[command(visible_alias = "list")]
    Ls {
        #[command(flatten)]
        scope: EnvScope,
        /// Print the API's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Set a secret or variable; the value comes from standard input or a hidden prompt, never
    /// from an argument.
    Add {
        /// Name from the manifest.
        name: String,
        #[command(flatten)]
        scope: EnvScope,
    },
    /// Remove a secret, or a variable's value (its default applies again).
    #[command(visible_alias = "remove")]
    Rm {
        /// Name from the manifest.
        name: String,
        #[command(flatten)]
        scope: EnvScope,
        /// Do not ask.
        #[arg(long, short)]
        yes: bool,
    },
    /// Write the environment's variables to a dotenv file for local development (secret values
    /// are write-only and not included).
    Pull {
        /// File to write.
        #[arg(default_value = ".env.local")]
        file: PathBuf,
        #[command(flatten)]
        scope: EnvScope,
        /// Replace an existing file without asking.
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RegistryCommand {
    /// Make opngw the docker CLI's credential helper for a registry: `docker push` and
    /// `docker pull` then sign in through the browser on first use.
    Setup {
        /// Registry host, e.g. `registry.example.com`.
        #[arg(env = "OPNGW_REGISTRY_HOST")]
        host: String,
        /// Directory for the `docker-credential-opngw` link (default: next to opngw, else
        /// `~/.local/bin`).
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Configuration directory of the docker CLI (default `~/.docker`).
        #[arg(long, env = "DOCKER_CONFIG")]
        docker_config: Option<PathBuf>,
    },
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
    /// Repositories of the organization.
    Repos {
        /// Part of the path.
        #[arg(long, short = 'q', default_value = "")]
        search: String,
        #[arg(long, default_value_t = 0)]
        offset: i64,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Tags of a repository with digest, size and creation time.
    Tags {
        /// Repository below the organization, e.g. `shop/api`.
        repository: String,
        #[arg(long, default_value_t = 0)]
        offset: i64,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Delete a manifest (and every tag pointing to it): `<repository>@<digest|tag>`.
    Delete {
        /// E.g. `shop/api@sha256:…` or `shop/api@1.0`.
        reference: String,
        /// Do not ask.
        #[arg(long, short)]
        yes: bool,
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
    let cwd = match cli.cwd {
        Some(cwd) => cwd,
        None => std::env::current_dir().map_err(|e| Error::Io("current directory".into(), e))?,
    };
    if let Command::Unlink = &cli.command {
        return project::unlink(&cwd, out);
    }
    let dir = profile::dir(cli.config_dir.as_deref())?;
    let options = login::Options {
        url: cli.url,
        token: cli.token,
        tenant: cli.tenant,
        ca_file: cli.ca_file,
    };
    let command = match cli.command {
        Command::Login { server, no_browser } => {
            return login::login(&options, server.as_deref(), !no_browser, &dir, out).await;
        }
        Command::Logout => return login::logout(&options, &dir, out).await,
        Command::Whoami => return login::whoami(&options, &dir, out).await,
        Command::Switch => {
            let stdin = std::io::stdin();
            if options.tenant.is_none() && !stdin.is_terminal() {
                return Err(Error::Usage("pass --tenant <id|slug>".into()));
            }
            return login::switch(&options, &dir, &mut stdin.lock(), out).await;
        }
        Command::Registry(command) => return run_registry(command, &options, &dir, out).await,
        project @ (Command::Link { .. }
        | Command::Deploy { .. }
        | Command::Logs { .. }
        | Command::Env(_)) => {
            // Locked only on a terminal: `env add` reads a piped value from standard input.
            let stdin = std::io::stdin();
            let mut lock = stdin.is_terminal().then(|| stdin.lock());
            let mut prompt = project::Prompt {
                input: lock.as_mut().map(|l| l as &mut dyn std::io::BufRead),
            };
            return run_project(project, &options, (&dir, &cwd), &mut prompt, out).await;
        }
        other => other,
    };
    let connection = login::connect(&options, &dir).await?;
    let (client, tenant) = (connection.client, connection.tenant);
    let command = match command {
        Command::Config(command) => command,
        Command::Audit(AuditCommand::Export { output }) => {
            let lines = client
                .text(&format!("/tenants/{tenant}/audit/export"))
                .await?;
            return save(output.as_deref(), &lines, out);
        }
        Command::App(command) => return app::run(&client, &tenant, command, out).await,
        _ => unreachable!("handled above"),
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

/// `link`, `deploy`, `logs` and `env`: commands on one application.
async fn run_project(
    command: Command,
    options: &login::Options,
    (dir, cwd): (&Path, &Path),
    prompt: &mut project::Prompt<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    match command {
        Command::Link { app, yes, json } => {
            project::link(options, dir, cwd, (app.as_deref(), yes, json), prompt, out).await
        }
        Command::Deploy {
            app,
            environment,
            prod,
            images,
            wait,
            json,
        } => {
            let target = project::target(options, dir, cwd, app.as_deref()).await?;
            let request = deploy::Request {
                environment: environment.as_deref(),
                prod,
                images: &images,
                wait,
                json,
            };
            deploy::deploy(target, &request, out).await
        }
        Command::Logs {
            app,
            environment,
            component,
            follow,
            since,
            build,
            tail,
            json,
        } => {
            let target = project::target(options, dir, cwd, app.as_deref()).await?;
            let request = logs::Request {
                environment: environment.as_deref(),
                component: component.as_deref(),
                follow,
                since: since.as_deref(),
                build,
                tail,
                json,
            };
            logs::logs(&target, &request, out).await
        }
        Command::Env(command) => {
            let scope = match &command {
                EnvCommand::Ls { scope, .. }
                | EnvCommand::Add { scope, .. }
                | EnvCommand::Rm { scope, .. }
                | EnvCommand::Pull { scope, .. } => scope,
            };
            let target = project::target(options, dir, cwd, scope.app.as_deref()).await?;
            let environment = scope.environment.as_deref();
            match &command {
                EnvCommand::Ls { json, .. } => env::list(&target, environment, *json, out).await,
                EnvCommand::Add { name, .. } => {
                    let terminal = prompt.interactive();
                    env::add(
                        &target,
                        (name, environment),
                        || env::read_value(name, terminal),
                        out,
                    )
                    .await
                }
                EnvCommand::Rm { name, yes, .. } => {
                    env::remove(&target, (name, environment, *yes), prompt, out).await
                }
                EnvCommand::Pull { file, yes, .. } => {
                    let file = if file.is_absolute() {
                        file.clone()
                    } else {
                        cwd.join(file)
                    };
                    env::pull(&target, (&file, environment, *yes), prompt, out).await
                }
            }
        }
        _ => unreachable!("not a project command"),
    }
}

async fn run_registry(
    command: RegistryCommand,
    options: &login::Options,
    dir: &Path,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let ca_file = options.ca_file.as_deref();
    let dirs = |docker_config: Option<PathBuf>| -> Result<registry::Dirs, Error> {
        Ok(registry::Dirs {
            docker: registry::docker_dir(docker_config)?,
            opngw: dir.to_owned(),
        })
    };
    match command {
        RegistryCommand::Setup {
            host,
            bin_dir,
            docker_config,
        } => registry::setup(
            &registry::Target::parse(&host)?,
            &dirs(docker_config)?,
            bin_dir.as_deref(),
            out,
        ),
        RegistryCommand::Login {
            host,
            no_browser,
            docker_config,
        } => {
            registry::login(
                &registry::Target::parse(&host)?,
                !no_browser,
                &dirs(docker_config)?,
                ca_file,
                out,
            )
            .await
        }
        RegistryCommand::Logout {
            host,
            docker_config,
        } => {
            registry::logout(
                &registry::Target::parse(&host)?,
                &dirs(docker_config)?,
                ca_file,
                out,
            )
            .await
        }
        RegistryCommand::Repos {
            search,
            offset,
            limit,
        } => {
            let (connection, org) = organization(options, dir).await?;
            let page = registry::Page { offset, limit };
            registry::repos(&connection.client, &org, &search, page, out).await
        }
        RegistryCommand::Tags {
            repository,
            offset,
            limit,
        } => {
            let (connection, org) = organization(options, dir).await?;
            let path =
                registry::repository_path(&repository, connection.organization_slug.as_deref());
            let page = registry::Page { offset, limit };
            registry::tags(&connection.client, &org, &path, page, out).await
        }
        RegistryCommand::Delete { reference, yes } => {
            let (connection, org) = organization(options, dir).await?;
            let (repository, reference) = registry::split_reference(&reference)?;
            let path =
                registry::repository_path(repository, connection.organization_slug.as_deref());
            let digest = registry::resolve(&connection.client, &org, &path, reference).await?;
            if !yes {
                let stdin = std::io::stdin();
                if !stdin.is_terminal() {
                    return Err(Error::Usage("pass --yes to delete without asking".into()));
                }
                write(
                    out,
                    &format!("Delete {path}@{digest} and every tag pointing to it? [y/N] "),
                )?;
                let _ = out.flush();
                let mut line = String::new();
                stdin
                    .read_line(&mut line)
                    .map_err(|e| Error::Io("standard input".into(), e))?;
                if !matches!(line.trim(), "y" | "Y" | "yes") {
                    return write(out, "Nothing deleted.\n");
                }
            }
            registry::delete(&connection.client, &org, &path, &digest, out).await
        }
    }
}

/// The connection and the id of the tenant's organization.
async fn organization(
    options: &login::Options,
    dir: &Path,
) -> Result<(login::Connection, String), Error> {
    let connection = login::connect(options, dir).await?;
    let org = connection.organization.clone().ok_or_else(|| {
        Error::Usage("the tenant's organization is unknown; run `opngw switch`".into())
    })?;
    Ok((connection, org))
}

/// Runs `docker-credential-opngw <action>` (the docker CLI's credential helper protocol): input
/// from standard input, the answer (or the error) on standard output.
///
/// # Errors
///
/// Returns why the action failed; the caller prints it on standard output, where the docker CLI
/// reads it.
pub async fn credential_helper<I, T>(args: I, out: &mut dyn Write) -> Result<(), Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let action = args
        .get(1)
        .and_then(|a| a.to_str())
        .ok_or_else(|| Error::Usage("usage: docker-credential-opngw get|store|erase|list".into()))?
        .to_owned();
    let dir = profile::dir(
        std::env::var_os("OPNGW_CONFIG_DIR")
            .map(PathBuf::from)
            .as_deref(),
    )?;
    let ca_file = std::env::var("OPNGW_CA_FILE").ok();
    let mut terminal = credential_helper::terminal();
    credential_helper::run(
        &action,
        &dir,
        ca_file.as_deref(),
        &mut std::io::stdin().lock(),
        out,
        terminal.as_mut().map(|t| t as &mut dyn Write),
    )
    .await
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
