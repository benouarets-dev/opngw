//! opngw command-line tool; called as `docker-credential-opngw` it is the docker CLI's credential
//! helper (ADR-0089).

use std::path::Path;
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let helper = std::env::args_os()
        .next()
        .and_then(|a| {
            Path::new(&a)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
        })
        .is_some_and(|name| name == "docker-credential-opngw");
    if helper {
        let mut stdout = std::io::stdout();
        return match opngw_cli::credential_helper(std::env::args_os(), &mut stdout).await {
            Ok(()) => ExitCode::SUCCESS,
            // The docker CLI reads the error from standard output.
            Err(e) => {
                println!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    match opngw_cli::run(std::env::args_os(), &mut std::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        // Help, version and usage errors, formatted by clap.
        Err(opngw_cli::Error::Args(e)) => {
            let _ = e.print();
            ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2))
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
