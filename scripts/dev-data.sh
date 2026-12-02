#!/usr/bin/env bash
# Attach the persistent local development state to this checkout/worktree.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${OPNGW_DEV_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/opngw/dev}"
LOCAL="$ROOT/.opngw/dev"

case "$DATA_DIR" in
  /*) ;;
  *) echo "OPNGW_DEV_DATA_DIR must be an absolute path" >&2; exit 1 ;;
esac

mkdir -p "$(dirname "$DATA_DIR")" "$ROOT/.opngw"

if [ -L "$LOCAL" ]; then
  current="$(cd "$LOCAL" && pwd -P)"
  expected="$(cd "$DATA_DIR" && pwd -P)"
  if [ "$current" != "$expected" ]; then
    echo "$LOCAL already points to a different data directory: $current" >&2
    exit 1
  fi
elif [ -d "$LOCAL" ]; then
  if [ -e "$DATA_DIR" ]; then
    echo "Both $LOCAL and $DATA_DIR contain data; refusing to overwrite either." >&2
    exit 1
  fi
  mv "$LOCAL" "$DATA_DIR"
  ln -s "$DATA_DIR" "$LOCAL"
elif [ -e "$LOCAL" ]; then
  echo "$LOCAL exists but is not a directory; refusing to replace it." >&2
  exit 1
else
  mkdir -p "$DATA_DIR"
  ln -s "$DATA_DIR" "$LOCAL"
fi

chmod 700 "$DATA_DIR"
echo "Development data: $DATA_DIR"
