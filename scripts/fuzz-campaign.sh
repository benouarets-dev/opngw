#!/usr/bin/env bash
# Extended fuzzing campaign across every parser target in fuzz/ (PLAN §13, M10).
#
#   scripts/fuzz-campaign.sh                    # 120 s per target (default)
#   OPNGW_FUZZ_SECONDS=45 scripts/fuzz-campaign.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

seconds=${OPNGW_FUZZ_SECONDS:-120}
targets=$(cargo +nightly fuzz list --fuzz-dir fuzz)

printf 'Running fuzzing campaign (%ss per target)\n\n' "$seconds"
printf '%-12s %s\n' "TARGET" "RESULT"
printf '%-12s %s\n' "------" "------"

for target in $targets; do
  summary=$(cargo +nightly fuzz run --fuzz-dir fuzz "$target" -- \
    -max_total_time="$seconds" -print_final_stats=0 2>&1 | grep -E '^Done ' | tail -1 || true)
  if [ -z "$summary" ]; then
    echo "fuzz target $target failed or produced no completion summary" >&2
    exit 1
  fi
  printf '%-12s %s\n' "$target" "$summary"
done

printf '\nFuzzing campaign completed with zero crashes.\n'
