//! opngw command-line tool.

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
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
