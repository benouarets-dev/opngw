//! The `opngw` command line tool, driven as a process against a real listener (end to end).
//!
//! The tool lives in its own repository (benouarets-dev/opngw-cli, ADR-0089). The tests run the
//! binary named by `OPNGW_CLI`; without it they skip (`scripts/check.sh` builds it from a checkout
//! of opngw-cli next to this repository and sets it).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// Variables of the tool that must not leak from the environment of the test run.
const CLEARED: &[&str] = &[
    "OPNGW_URL",
    "OPNGW_TOKEN",
    "OPNGW_TENANT",
    "OPNGW_CA_FILE",
    "OPNGW_CONFIG_DIR",
    "OPNGW_REGISTRY_HOST",
    "DOCKER_CONFIG",
];

/// The binary of `OPNGW_CLI`; `None` (and a note) when it is not set.
pub fn binary() -> Option<PathBuf> {
    let Some(path) = std::env::var_os("OPNGW_CLI") else {
        eprintln!("skipped: no opngw binary (set OPNGW_CLI, see scripts/check.sh)");
        return None;
    };
    let path = PathBuf::from(path);
    // A set but wrong path is a mistake, not a reason to skip.
    assert!(path.is_file(), "OPNGW_CLI is no file: {}", path.display());
    Some(path)
}

/// Result of one run: success, standard output and standard error.
#[derive(Debug)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Standard output of a successful run; panics with both streams otherwise.
    pub fn unwrap(self) -> String {
        assert!(self.ok, "opngw failed: {}{}", self.stdout, self.stderr);
        self.stdout
    }

    /// Standard error of a failed run; panics otherwise.
    pub fn unwrap_err(self) -> String {
        assert!(!self.ok, "opngw succeeded: {}", self.stdout);
        self.stderr
    }
}

/// A running `opngw` whose standard output can be read while it runs.
pub struct Running {
    stdout: Arc<Mutex<Vec<u8>>>,
    done: tokio::task::JoinHandle<Output>,
}

impl Running {
    /// Standard output so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout.lock().unwrap()).into_owned()
    }

    /// Waits for the end of the run.
    pub async fn finish(self) -> Output {
        self.done.await.unwrap()
    }
}

/// Starts `binary args…` with a fresh configuration directory (unless `--config-dir` is given)
/// and no standard input.
pub fn spawn(binary: &std::path::Path, args: &[&str]) -> Running {
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in CLEARED {
        command.env_remove(name);
    }
    let config = std::env::temp_dir().join(format!("opngw-cli-config-{}", uuid::Uuid::now_v7()));
    command.env("OPNGW_CONFIG_DIR", &config);
    let mut child = command.spawn().unwrap();
    let stdout = Arc::new(Mutex::new(Vec::new()));
    let mut pipe = child.stdout.take().unwrap();
    let mut errors = child.stderr.take().unwrap();
    let sink = Arc::clone(&stdout);
    let done = tokio::task::spawn_blocking(move || {
        let reader = std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink.lock().unwrap().extend_from_slice(&buffer[..n]),
                }
            }
            sink
        });
        let mut stderr = String::new();
        errors.read_to_string(&mut stderr).unwrap();
        let status = child.wait().unwrap();
        let stdout = reader.join().unwrap();
        let _ = std::fs::remove_dir_all(&config);
        let stdout = String::from_utf8_lossy(&stdout.lock().unwrap()).into_owned();
        Output {
            ok: status.success(),
            stdout,
            stderr,
        }
    });
    Running { stdout, done }
}

/// Runs `binary args…` to its end.
pub async fn run(binary: &std::path::Path, args: &[&str]) -> Output {
    spawn(binary, args).finish().await
}
