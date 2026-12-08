#!/usr/bin/env bash
# All quality and security gates of opngw (PLAN §13).
# The gates run locally before every push and release tag; GitHub Actions only builds releases
# (.github/workflows/release.yml, ADR-0075).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# rustup is keg-only in Homebrew
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
# Keep dev/test disk footprint and RAM usage minimal across all Cargo invocations.
export CARGO_INCREMENTAL=0

# Each step prints how long the previous one took, and the total at the end (to see where the
# gate spends its time).
STEP_NAME=""
STEP_START=$SECONDS
step_done() {
  [ -n "$STEP_NAME" ] && printf '\033[2m    %s: %ds\033[0m\n' "$STEP_NAME" "$((SECONDS - STEP_START))"
  return 0
}
step() {
  step_done
  STEP_NAME="$*"
  STEP_START=$SECONDS
  printf '\n\033[1;34m==> %s\033[0m\n' "$*"
}

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing: $1 (brew install $2)" >&2; exit 1; }
}
require cargo rustup
require cargo-deny cargo-deny
require cargo-audit cargo-audit
require gitleaks gitleaks
require shellcheck shellcheck
require cargo-fuzz cargo-fuzz
require cargo-nextest cargo-nextest
rustup toolchain list | grep -q '^nightly' || { echo "missing: nightly toolchain (rustup toolchain install nightly)" >&2; exit 1; }

# OPNGW_GATE_FAST=1 (set by opngw-gate and opngw-merge): the slow ACME run against Pebble and the
# fuzzing run only when the change against origin/main touches a path listed for them in
# scripts/gate-triggers.txt. Unset (the nightly gate, scripts/release.sh, a plain run of this
# script) every step runs. Without origin/main to compare against, every step runs too.
CHANGED=""
CHANGED_KNOWN=0
if [ "${OPNGW_GATE_FAST:-0}" = 1 ] && base="$(git merge-base HEAD origin/main 2>/dev/null)"; then
  CHANGED="$( { git diff --name-only "$base" HEAD; git diff --name-only HEAD; } 2>/dev/null | sort -u)"
  CHANGED_KNOWN=1
fi
# triggered <section>: true when a changed file starts with a prefix of [<section>], or when the
# change is not known (full gate).
triggered() {
  [ "$CHANGED_KNOWN" = 1 ] || return 0
  local prefix file
  while IFS= read -r prefix; do
    while IFS= read -r file; do
      [ -n "$file" ] && [[ "$file" == "$prefix"* ]] && return 0
    done <<<"$CHANGED"
  done < <(awk -v s="[$1]" '/^\[/{on=($0==s); next} on && !/^#/ && NF' scripts/gate-triggers.txt)
  return 1
}

# All build output goes below one directory: CARGO_TARGET_DIR when set (opngw-slot on the dev
# host keeps one per worktree, so a gate only rebuilds what changed), else target/.
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"

step "Migrations: unique version numbers"
# Two migrations with the same number are both applied under one version and break every
# installation that already ran one of them ("previously applied but has been modified").
for dir in crates/opngw-control/migrations/*/; do
  dupes=$(ls "$dir" | grep -E '^[0-9]+_' | cut -d_ -f1 | sort | uniq -d)
  [ -z "$dupes" ] || { echo "duplicate migration numbers in $dir: $dupes" >&2; exit 1; }
done

step "Migrations: SQLite and PostgreSQL pairs"
# Every migration is a pair with the same file name in sqlite/ and postgres/ (ADR-0150 §5).
mig=crates/opngw-control/migrations
if [ -d "$mig/postgres" ]; then
  unpaired=$( (cd "$mig/sqlite" && ls *.sql; cd ../postgres && ls *.sql) | sort | uniq -u)
  [ -z "$unpaired" ] || { echo "migrations without their SQLite/PostgreSQL twin (ADR-0150 §5): $unpaired" >&2; exit 1; }
fi

step "Migrations: SQLite table rebuilds keep foreign keys"
# A table dropped while foreign keys are enforced cascades into what references it (0205 of the
# builder nodes would have emptied runner_runtimes and storage_placements).
python3 scripts/sqlite-rebuilds.py
bash scripts/sqlite-rebuilds-test.sh

step "Workers runtime catalog matches the shipped workerd (ADR-0166 §2)"
python3 scripts/workers-runtime.py --check

step "Rust: formatting"
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check

step "Rust: Clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

# The agent skills live in benouarets-dev/opngw-skills; the facts test of opngw-control reads a
# checkout next to this one (or OPNGW_SKILLS_DIR) and skips without it, so require it here.
SKILLS="${OPNGW_SKILLS_DIR:-$ROOT/../opngw-skills}"
if [ "${OPNGW_SKIP_SKILLS:-0}" != 1 ]; then
  [ -f "$SKILLS/opngw/SKILL.md" ] || {
    echo "missing: opngw-skills next to this checkout (git clone https://github.com/benouarets-dev/opngw-skills ../opngw-skills), or OPNGW_SKIP_SKILLS=1" >&2
    exit 1
  }
  export OPNGW_SKILLS_DIR="$SKILLS"
fi

# The command line tool lives in benouarets-dev/opngw-cli; opngw-control's end-to-end tests drive
# its binary (OPNGW_CLI) against a real listener and skip without it, so build it from a checkout
# next to this one.
if [ -z "${OPNGW_CLI:-}" ] && [ "${OPNGW_SKIP_CLI:-0}" != 1 ]; then
  CLI_DIR="${OPNGW_CLI_DIR:-$ROOT/../opngw-cli}"
  [ -f "$CLI_DIR/Cargo.toml" ] || {
    echo "missing: opngw-cli next to this checkout (git clone https://github.com/benouarets-dev/opngw-cli ../opngw-cli), OPNGW_CLI=<binary> or OPNGW_SKIP_CLI=1" >&2
    exit 1
  }
  step "opngw CLI for the end-to-end tests ($CLI_DIR)"
  cargo build -q --locked --manifest-path "$CLI_DIR/Cargo.toml" --target-dir "$TARGET/opngw-cli"
  export OPNGW_CLI="$TARGET/opngw-cli/debug/opngw"
fi

step "install.sh: kept settings"
scripts/install-settings-test.sh >/dev/null

step "Host scripts: shellcheck"
shellcheck -x deploy/host/install-runner.sh deploy/host/opngw-firewall.sh scripts/install-settings-test.sh \
  scripts/e2e-install-runner.sh

step "install-runner.sh: end to end in a systemd container"
if ! triggered install-runner; then
  echo "skipped: fast gate, no path of [install-runner] in scripts/gate-triggers.txt changed (runs nightly)"
else
  scripts/e2e-install-runner.sh
fi

step "Release images: a state directory for every volume mount"
# A named volume takes its owner from the image only for directories the image has (65532);
# a mount path missing from deploy/docker/state-dirs.txt leaves its volume root-owned.
missing="$(grep -oE '^\s+- [a-z-]+:/(var/lib/opngw[a-z-]*|shared)' docker-compose.yml | sed 's/.*:\///' \
  | sort -u | grep -vxF -f <(grep -v '^#' deploy/docker/state-dirs.txt) || true)"
if [ -n "$missing" ]; then
  echo "not in deploy/docker/state-dirs.txt: $missing" >&2
  exit 1
fi

# OPNGW_REGATE=1: the re-gate after opngw-merge rebased a branch whose full gate was green onto a
# main whose new commits had full gates of their own. The slow ACME run against Pebble and the
# fuzzing are skipped unless BOTH sides touched what they test: the branch's own changes
# (OPNGW_REGATE_OLD_BASE..OPNGW_REGATE_BRANCH, as gated) and main's new commits
# (OPNGW_REGATE_OLD_BASE..HEAD's main base). Release gates never set it.
regate_skips() {
  [ "${OPNGW_REGATE:-0}" = 1 ] && [ -n "${OPNGW_REGATE_OLD_BASE:-}" ] && [ -n "${OPNGW_REGATE_BRANCH:-}" ] || return 1
  local new_base
  new_base="$(git merge-base HEAD origin/main 2>/dev/null)" || return 1
  if ! git diff --quiet "$OPNGW_REGATE_OLD_BASE" "$OPNGW_REGATE_BRANCH" -- "$@" 2>/dev/null &&
     ! git diff --quiet "$OPNGW_REGATE_OLD_BASE" "$new_base" -- "$@" 2>/dev/null; then
    return 1
  fi
  return 0
}

step "Rust: build the tests"
# Everything the parallel steps below run is built here once, so they only run binaries and never
# wait on each other for Cargo's build lock.
cargo nextest run --workspace --locked --no-run
[ "${OPNGW_SKIP_SKILLS:-0}" = 1 ] || cargo build -q -p opngw-gateway --locked

# The SQLite tests, the PostgreSQL run of the store tests, the agent skills and the ACME run
# against Pebble are independent of each other and run at the same time, each into its own log;
# the logs are printed one after the other once all are done. The two test runs split the cores
# (OPNGW_GATE_TEST_THREADS / OPNGW_GATE_PG_THREADS) so the machine is not oversubscribed.
JOBS="$TARGET/gate-jobs"
rm -rf "$JOBS"; mkdir -p "$JOBS"
cores="$(nproc 2>/dev/null || echo 8)"
pg_threads="${OPNGW_GATE_PG_THREADS:-$(( cores / 4 > 2 ? cores / 4 : 2 ))}"
test_threads="${OPNGW_GATE_TEST_THREADS:-$(( cores - pg_threads > 2 ? cores - pg_threads : 2 ))}"
job_names=()
job() { # job <name> <command...>: runs in the background, its log and exit code under $JOBS
  local n=${#job_names[@]}
  job_names+=("$1"); shift
  ( start=$SECONDS; set +e; "$@" >"$JOBS/$n.log" 2>&1; echo "$? $((SECONDS - start))" >"$JOBS/$n.rc" ) &
}

job_tests() {
  # SQLite here; the PostgreSQL run of the store tests is its own job. cargo-nextest runs the tests
  # of all test binaries in parallel, each in its own process; it does not run doc tests, so they
  # follow with cargo test --doc.
  env -u OPNGW_TEST_POSTGRES_URL cargo nextest run --workspace --locked --no-fail-fast --test-threads "$test_threads" &&
    env -u OPNGW_TEST_POSTGRES_URL cargo test --workspace --locked --doc
}
job "Rust: tests" job_tests

job_pg() {
  if [ -n "${OPNGW_TEST_POSTGRES_URL:-}" ]; then
    # The store's unit tests and the integration tests that open a store, each test on its own
    # database opngw_test_<uuid> of that server; the databases are dropped afterwards.
    local status=0
    OPNGW_TEST_POSTGRES_URL="$OPNGW_TEST_POSTGRES_URL" cargo nextest run -p opngw-control --locked \
      --no-fail-fast --test-threads "$pg_threads" --lib --test api --test billing --test email --test email_routing --test github --test provisioning || status=$?
    scripts/pg-test-dbs.sh drop "$OPNGW_TEST_POSTGRES_URL" || true
    return "$status"
  fi
  echo "skipped: OPNGW_TEST_POSTGRES_URL is not set (the dev host and the release gate set it)"
}
job "Rust: control plane store against PostgreSQL (ADR-0150 §6)" job_pg

if [ "${OPNGW_SKIP_SKILLS:-0}" != 1 ]; then
  job "Agent skills: installer and starters" env OPNGW_GATEWAY="$TARGET/debug/opngw-gateway" "$SKILLS/scripts/check.sh"
fi

job_acme() {
  if regate_skips crates/opngw-control/src/acme.rs crates/opngw-control/src/acme_server.rs crates/opngw-control/src/acme_server \
      crates/opngw-control/src/api/acme.rs crates/opngw-control/src/store/acme.rs crates/opngw-control/src/store/acme_server.rs \
      crates/opngw-control/src/store/platform_acme.rs crates/opngw-proxy/src/tls.rs crates/opngw-gateway/tests/sync.rs scripts/pebble.sh; then
    echo "skipped: re-gate after a rebase (OPNGW_REGATE=1), not both the branch and main changed ACME code"
  elif ! triggered acme; then
    echo "skipped: fast gate, no path of [acme] in scripts/gate-triggers.txt changed (runs nightly)"
  else
    scripts/pebble.sh
    OPNGW_PEBBLE="$PWD/.tools/pebble" cargo test -p opngw-gateway --test sync --locked -- --ignored acme
  fi
}
job "ACME: end to end against Pebble" job_acme

wait
step_done
STEP_NAME=""
failed=()
for i in "${!job_names[@]}"; do
  printf '\n\033[1;34m==> %s\033[0m\n' "${job_names[$i]}"
  cat "$JOBS/$i.log"
  read -r rc secs <"$JOBS/$i.rc" || { rc=1; secs=0; }
  printf '\033[2m    %s: %ds\033[0m\n' "${job_names[$i]}" "$secs"
  [ "$rc" = 0 ] || failed+=("${job_names[$i]}")
done
if [ ${#failed[@]} -gt 0 ]; then
  printf '\nfailed: %s\n' "${failed[@]}" >&2
  exit 1
fi

step "Rust: cargo deny"
cargo deny --locked check

step "Rust: cargo audit"
cargo audit --deny warnings


step "Fuzzing: short run per target (OPNGW_FUZZ_SECONDS, default 15)"
# cargo-fuzz has no --locked and re-resolves fuzz/Cargo.lock whenever the workspace's crates
# change; the gate must not leave the tree dirty (opngw-merge refuses a dirty tree), so the
# lockfile is put back afterwards. Refresh it on purpose with `cargo update --manifest-path
# fuzz/Cargo.toml` when you want the new resolution committed.
if regate_skips fuzz crates/opngw-core crates/opngw-pki crates/opngw-proxy crates/opngw-saml crates/opngw-waf; then
  echo "skipped: re-gate after a rebase (OPNGW_REGATE=1), not both the branch and main changed fuzzed code"
elif ! triggered fuzz; then
  echo "skipped: fast gate, no path of [fuzz] in scripts/gate-triggers.txt changed (runs nightly, longer)"
else
  cp fuzz/Cargo.lock "$TARGET/fuzz-Cargo.lock.keep"
  trap 'cp "$TARGET/fuzz-Cargo.lock.keep" "$ROOT/fuzz/Cargo.lock" 2>/dev/null || true' EXIT
  for target in $(cargo +nightly fuzz list --fuzz-dir fuzz); do
    cargo +nightly fuzz run --fuzz-dir fuzz --target-dir "$TARGET/fuzz" "$target" -- \
      -max_total_time="${OPNGW_FUZZ_SECONDS:-15}" -print_final_stats=0 2>&1 | tail -1
  done
fi

step "Secret scan"
gitleaks dir --no-banner --redact --config .gitleaks.toml .

step "Clean build artifacts"
"$ROOT/scripts/clean.sh"

step_done
printf '\n\033[1;32mAll gates green\033[0m (%dm %ds).\n' "$((SECONDS / 60))" "$((SECONDS % 60))"
