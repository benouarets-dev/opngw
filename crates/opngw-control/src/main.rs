//! opngw control plane and management API.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use opngw_control::config::ControlConfig;
use opngw_control::server;
use tracing_subscriber::EnvFilter;

/// opngw control plane: management API for console, CLI and automation.
#[derive(Debug, Parser)]
#[command(version = opngw_core::VERSION)]
struct Args {
    /// Path of the TOML configuration file.
    #[arg(
        short,
        long,
        global = true,
        env = "OPNGW_CONTROL_CONFIG",
        default_value = "/etc/opngw/control.toml"
    )]
    config: PathBuf,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Write a consistent online SQLite backup (mode 0600) to this file, verify it, and exit.
    #[arg(long, value_name = "FILE", conflicts_with = "check")]
    backup: Option<PathBuf>,
    /// Copy the SQLite store of the configuration into this new PostgreSQL database, verify row
    /// counts and checksums, and exit (ADR-0152). Every control plane instance must be stopped.
    #[arg(long, value_name = "POSTGRES_URL", conflicts_with_all = ["check", "backup"])]
    migrate_to: Option<String>,
    /// With `--migrate-to`: copy and verify, then roll the PostgreSQL side back.
    #[arg(long, requires = "migrate_to")]
    dry_run: bool,
    /// Human-readable logs instead of JSON.
    #[arg(long, global = true)]
    pretty: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

/// Maintenance commands on the host; without one, `opngw-control` serves.
#[derive(Debug, Subcommand)]
enum Command {
    /// The one-time setup token of an installation without users: tells whether one is pending
    /// (only its hash is stored, so it cannot be shown again); `--rotate` prints a fresh one and
    /// the previous one stops working, also in the running control plane.
    SetupToken {
        /// Replace the pending token and print the new one.
        #[arg(long)]
        rotate: bool,
    },
    /// Exits 0 when the control plane on this host answers `GET /readyz` on its listener (the
    /// store is reachable); for container health checks, which have no shell or curl in the image.
    Ready,
    /// Sign-in approval in the opngw app (ADR-0163 §5), for the host's operator.
    #[command(subcommand)]
    Mfa(MfaCommand),
}

/// `opngw-control mfa …`
#[derive(Debug, Subcommand)]
enum MfaCommand {
    /// Break-glass for an account that lost its phone and has no recovery codes: ends every app
    /// session, pairing and open sign-in request of the account (audited as `mfa.reset`). The
    /// person signs in with their passkey again and connects a new phone.
    Reset {
        /// The account's e-mail address.
        email: String,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // A command's logs go to stderr: stdout carries only its result (the setup token).
    let to_stderr = args.command.is_some();
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(move || -> Box<dyn std::io::Write> {
            if to_stderr {
                Box::new(std::io::stderr())
            } else {
                Box::new(std::io::stdout())
            }
        });
    if args.pretty {
        logs.init();
    } else {
        logs.json().flatten_event(true).init();
    }

    let config = match ControlConfig::load(&args.config) {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "configuration rejected");
            return ExitCode::FAILURE;
        }
    };
    if args.check {
        tracing::info!(config = %args.config.display(), "configuration is valid");
        return ExitCode::SUCCESS;
    }

    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        tracing::error!("cannot start runtime");
        return ExitCode::FAILURE;
    };
    runtime.block_on(async {
        if let Some(target) = args.migrate_to {
            return match migrate(&config.database.url, &target, args.dry_run).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    tracing::error!(error = %err, "migration to PostgreSQL failed; nothing was changed");
                    ExitCode::FAILURE
                }
            };
        }
        if let Some(Command::Ready) = args.command {
            return ready(&config).await;
        }
        if let Some(Command::SetupToken { rotate }) = args.command {
            return setup_token(&config, rotate).await;
        }
        if let Some(Command::Mfa(MfaCommand::Reset { email })) = &args.command {
            return mfa_reset(&config, email).await;
        }
        if let Some(dest) = args.backup {
            let result: Result<(), String> = async {
                let store = opngw_control::store::SqliteStore::open(&config.database.url)
                    .await
                    .map_err(|e| format!("open source database: {e}"))?;
                store
                    .backup(&dest)
                    .await
                    .map_err(|e| format!("write backup {}: {e}", dest.display()))?;
                let verify_url = format!("sqlite://{}", dest.display());
                let restored = opngw_control::store::SqliteStore::open(&verify_url)
                    .await
                    .map_err(|e| format!("open backup for verification: {e}"))?;
                restored
                    .integrity_check()
                    .await
                    .map_err(|e| format!("verify backup: {e}"))?;
                Ok(())
            }
            .await;
            return match result {
                Ok(()) => {
                    tracing::info!(backup = %dest.display(), "database backup written and verified");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "database backup failed");
                    ExitCode::FAILURE
                }
            };
        }
        let result = async {
            let states = server::state(&config).await?;
            tracing::info!(version = opngw_core::VERSION, "opngw-control started");
            server::serve(&config, states, shutdown_signal()).await
        }
        .await;
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!(error = %err, "opngw-control failed");
                ExitCode::FAILURE
            }
        }
    })
}

/// `opngw-control mfa reset <email>`: prints only the account id and how many app sessions ended.
async fn mfa_reset(config: &ControlConfig, email: &str) -> ExitCode {
    let store = match opngw_control::store::SqliteStore::open(&config.database.url).await {
        Ok(store) => store,
        Err(err) => {
            tracing::error!(error = %err, "cannot open the database");
            return ExitCode::FAILURE;
        }
    };
    match opngw_control::mfa::reset(&store, email).await {
        Ok(Some((user, ended))) => {
            println!(
                "account {user}: {ended} app session(s) ended; sign in with a passkey and connect \
                 a phone again"
            );
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!("no account has this e-mail address");
            ExitCode::FAILURE
        }
        Err(err) => {
            tracing::error!(error = %err, "mfa reset failed");
            ExitCode::FAILURE
        }
    }
}

/// `opngw-control setup-token [--rotate]`: the plaintext goes to stdout only, never to the log.
async fn setup_token(config: &ControlConfig, rotate: bool) -> ExitCode {
    use opngw_control::store::Store;
    let store = match opngw_control::store::SqliteStore::open(&config.database.url).await {
        Ok(store) => store,
        Err(err) => {
            tracing::error!(error = %err, "cannot open the database");
            return ExitCode::FAILURE;
        }
    };
    let users = match store.user_count().await {
        Ok(users) => users,
        Err(err) => {
            tracing::error!(error = %err, "cannot read the database");
            return ExitCode::FAILURE;
        }
    };
    if users != 0 {
        eprintln!("the installation is set up: there is no setup token any more");
        return if rotate {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    if !rotate {
        return match store.setup_token().await {
            Ok(Some((_, created_at))) => {
                eprintln!(
                    "a setup token is pending (created {}); `opngw-control setup-token --rotate` \
                     prints a fresh one",
                    opngw_control::clock::format(created_at)
                );
                ExitCode::SUCCESS
            }
            Ok(None) => {
                eprintln!(
                    "no setup token yet: opngw-control creates one on its first start, or run \
                     `opngw-control setup-token --rotate`"
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                tracing::error!(error = %err, "cannot read the database");
                ExitCode::FAILURE
            }
        };
    }
    match server::rotate_setup_token(&store).await {
        Ok(secret) => {
            tracing::warn!("setup token rotated; the previous one no longer works");
            println!("{secret}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            tracing::error!(error = %err, "cannot rotate the setup token");
            ExitCode::FAILURE
        }
    }
}

/// Completes on Ctrl-C or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received");
}

/// `--migrate-to` (ADR-0152): backup of the SQLite file, copy, verification, report.
async fn migrate(source: &str, target: &str, dry_run: bool) -> Result<(), String> {
    use opngw_control::store::SqlStore;
    let from = SqlStore::open(source)
        .await
        .map_err(|e| format!("open SQLite store: {e}"))?;
    let file = source
        .strip_prefix("sqlite://")
        .or_else(|| source.strip_prefix("sqlite:"))
        .map(|p| p.split('?').next().unwrap_or(p).to_owned())
        .filter(|p| !p.contains(":memory:"));
    if let Some(file) = &file {
        let stamp = opngw_control::clock::format(opngw_control::clock::now()).replace(':', "-");
        let backup = PathBuf::from(format!("{file}.pre-postgres-{stamp}"));
        from.backup(&backup)
            .await
            .map_err(|e| format!("backup {}: {e}", backup.display()))?;
        tracing::info!(backup = %backup.display(), "SQLite backup written");
    }
    let to = SqlStore::open(target)
        .await
        .map_err(|e| format!("open PostgreSQL store: {e}"))?;
    let report = opngw_control::store::migrate::sqlite_to_postgres(&from, &to, dry_run)
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(file) = &file {
        let path = format!("{file}.migrated-to-postgres.json");
        std::fs::write(&path, &json).map_err(|e| format!("{path}: {e}"))?;
    }
    println!("{json}");
    let rows: u64 = report.tables.iter().map(|t| t.rows).sum();
    tracing::info!(
        tables = report.tables.len(),
        rows,
        dry_run,
        "store copied to PostgreSQL and verified; set [database] url to the PostgreSQL URL"
    );
    Ok(())
}

/// `ready`: one HTTP/1.0 request to `/readyz` on the listener (loopback when it listens on all
/// addresses); with TLS on the listener, a TCP connection counts.
async fn ready(config: &ControlConfig) -> ExitCode {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut address = config.listener.address;
    if address.ip().is_unspecified() {
        address.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let tls = config.listener.tls.is_some();
    let probe = async move {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        if tls {
            return Ok::<bool, std::io::Error>(true);
        }
        stream
            .write_all(b"GET /readyz HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut head = [0_u8; 12];
        stream.read_exact(&mut head).await?;
        Ok(head.get(9..12) == Some(b"200".as_slice()))
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
