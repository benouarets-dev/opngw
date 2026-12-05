//! opngw load balancer (edge): terminates TLS and forwards to healthy gateways (PLAN §6.1).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use opngw_core::config::EdgeConfig;
use opngw_proxy::edge::EdgeServer;
use tracing_subscriber::EnvFilter;

/// opngw edge: distributes HTTPS traffic over the gateways of the cluster.
#[derive(Debug, Parser)]
#[command(version = opngw_core::VERSION)]
struct Args {
    /// Path of the TOML configuration file.
    #[arg(
        short,
        long,
        env = "OPNGW_CONFIG",
        default_value = "/etc/opngw/edge.toml"
    )]
    config: PathBuf,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Human-readable logs instead of JSON.
    #[arg(long)]
    pretty: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    init_logging(args.pretty);

    let config = match EdgeConfig::load(&args.config) {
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

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            tracing::error!(error = %err, "cannot start runtime");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let server = match EdgeServer::bind(&config).await {
            Ok(server) => server,
            Err(err) => {
                tracing::error!(error = %err, "cannot start edge");
                return ExitCode::FAILURE;
            }
        };
        let admin = server
            .admin_addr()
            .map_or_else(|_| "-".to_owned(), |a| a.to_string());
        tracing::info!(version = opngw_core::VERSION, admin, "opngw-edge started");
        server.run(shutdown_signal()).await;
        ExitCode::SUCCESS
    })
}

fn init_logging(pretty: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if pretty {
        builder.init();
    } else {
        builder
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .init();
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
