//! opngw control plane and management API.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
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
    /// Human-readable logs instead of JSON.
    #[arg(long)]
    pretty: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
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
