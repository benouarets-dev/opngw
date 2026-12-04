#!/bin/sh
# Installs the opngw command line tool (https://github.com/benouarets-dev/opngw-cli).
#
#   curl -fsSL https://<console>/cli/install | sh
#   curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw-cli/main/install.sh | sh
#
# Every opngw installation serves this script at <console>/cli/install with DEFAULT_SERVER filled in;
# the installer then remembers that console in the CLI's config.json (when there is none yet), so
# `opngw login` needs no --server. opngw vendors a copy (crates/opngw-control/assets/cli-install.sh
# in benouarets-dev/opngw): copy this file there after every change; its tests fail on drift.
#
# Downloads the archive for this system from a GitHub release, checks its SHA-256 against the
# release's checksums.txt, installs `opngw` and links `docker-credential-opngw` to it.
#
# Environment:
#   OPNGW_VERSION       release to install, e.g. 0.1.12 (default: the latest release)
#   OPNGW_INSTALL_DIR   target directory (default: /usr/local/bin if writable, else ~/.local/bin)
#   OPNGW_RELEASES_URL  base of the releases (default: https://github.com/benouarets-dev/opngw-cli/releases)
#   OPNGW_SERVER        console to remember for `opngw login` (default: DEFAULT_SERVER below)
#
# Windows: see the README (PowerShell).
set -eu

# The console that serves this script; an opngw installation replaces this exact line with its
# shell-quoted origin. Empty: no console is remembered.
DEFAULT_SERVER=''

RELEASES="${OPNGW_RELEASES_URL:-https://github.com/benouarets-dev/opngw-cli/releases}"
# Only HTTPS, also across redirects; another scheme only when OPNGW_RELEASES_URL names one (mirrors, tests).
case "$RELEASES" in
  https://*) PROTO='=https' WGET_HTTPS='--https-only' ;;
  *) PROTO='=https,http,file' WGET_HTTPS='' ;;
esac

say() { printf '%s\n' "$*"; }
fail() {
  printf 'opngw install: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required but not installed"
}

# Downloads $1 to the file $2.
download() {
  if command -v curl >/dev/null 2>&1; then
    curl --proto "$PROTO" --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" || fail "download failed: $1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q $WGET_HTTPS -O "$2" "$1" || fail "download failed: $1"
  else
    fail "curl or wget is required"
  fi
}

# The newest release's version (the redirect of releases/latest names its tag).
latest_version() {
  if command -v curl >/dev/null 2>&1; then
    url="$(curl --proto "$PROTO" --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "$RELEASES/latest")" \
      || fail "could not look up the latest release at $RELEASES/latest"
  else
    url="$(wget -q $WGET_HTTPS -S --spider "$RELEASES/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')"
  fi
  version="${url##*/tag/v}"
  case "$version" in
    [0-9]*.[0-9]*.[0-9]*) printf '%s\n' "$version" ;;
    *) fail "could not find the latest release at $RELEASES (set OPNGW_VERSION)" ;;
  esac
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      os=apple-darwin
      # A shell under Rosetta reports x86_64 on Apple silicon; the native build is faster.
      if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
        arch=arm64
      fi
      ;;
    Linux) os=unknown-linux-musl ;;
    MINGW* | MSYS* | CYGWIN* | Windows_NT)
      fail "on Windows, install with PowerShell or download the .zip (see https://github.com/benouarets-dev/opngw-cli#windows)"
      ;;
    *) fail "unsupported operating system: $os" ;;
  esac
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=aarch64 ;;
    *) fail "unsupported architecture: $arch (supported: x86_64, aarch64)" ;;
  esac
  printf '%s-%s\n' "$arch" "$os"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | sed 's/^.* //'
  else
    fail "sha256sum, shasum or openssl is required to verify the download"
  fi
}

install_dir() {
  if [ -n "${OPNGW_INSTALL_DIR:-}" ]; then
    printf '%s\n' "$OPNGW_INSTALL_DIR"
  elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    printf '%s\n' /usr/local/bin
  else
    [ -n "${HOME:-}" ] || fail "HOME is not set; set OPNGW_INSTALL_DIR"
    printf '%s\n' "$HOME/.local/bin"
  fi
}

# The CLI's configuration directory (as `opngw` finds it).
config_dir() {
  if [ -n "${OPNGW_CONFIG_DIR:-}" ]; then
    printf '%s\n' "$OPNGW_CONFIG_DIR"
  elif [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s\n' "$XDG_CONFIG_HOME/opngw"
  elif [ -n "${HOME:-}" ]; then
    printf '%s\n' "$HOME/.config/opngw"
  fi
}

# Remembers the console $1 for `opngw login` when the CLI has no configuration yet (an existing
# one is never touched). Succeeds only when it wrote the file.
remember_server() {
  # Only a plain http(s) URL, so it needs no escaping inside the JSON string.
  case "$1" in
    https://* | http://*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    *[!]A-Za-z0-9.:/_~%+@[-]*) return 1 ;;
  esac
  dir="$(config_dir)"
  [ -n "$dir" ] || return 1
  [ ! -e "$dir/config.json" ] || return 1
  (
    umask 077
    mkdir -p "$dir" && printf '{\n  "server": "%s"\n}\n' "$1" >"$dir/config.json"
  ) 2>/dev/null || return 1
}

main() {
  need uname
  need tar
  need mktemp

  target="$(detect_target)"
  version="${OPNGW_VERSION:-}"
  version="${version#v}"
  [ -n "$version" ] || version="$(latest_version)"
  archive="opngw-$version-$target.tar.gz"
  base="$RELEASES/download/v$version"

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT INT TERM

  say "Downloading opngw $version ($target)"
  download "$base/$archive" "$tmp/$archive"
  download "$base/checksums.txt" "$tmp/checksums.txt"

  expected="$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")"
  [ -n "$expected" ] || fail "checksums.txt of v$version lists no $archive"
  actual="$(sha256 "$tmp/$archive")"
  [ "$expected" = "$actual" ] || fail "SHA-256 mismatch for $archive (expected $expected, got $actual)"

  mkdir "$tmp/unpacked"
  tar -xzf "$tmp/$archive" -C "$tmp/unpacked" || fail "could not unpack $archive"
  [ -f "$tmp/unpacked/opngw" ] || fail "$archive contains no opngw binary"

  dir="$(install_dir)"
  mkdir -p "$dir" || fail "could not create $dir (set OPNGW_INSTALL_DIR)"
  [ -w "$dir" ] || fail "$dir is not writable (set OPNGW_INSTALL_DIR, or run with sudo)"
  # Replace atomically, so a running opngw is never half overwritten.
  cp "$tmp/unpacked/opngw" "$dir/.opngw.new" || fail "could not write to $dir"
  chmod 755 "$dir/.opngw.new"
  mv -f "$dir/.opngw.new" "$dir/opngw"
  # The docker CLI's credential helper is the same binary (`opngw registry setup`).
  ln -sf opngw "$dir/docker-credential-opngw"

  say "Installed $("$dir/opngw" --version) to $dir/opngw"
  say "Linked $dir/docker-credential-opngw"
  case ":${PATH:-}:" in
    *":$dir:"*) ;;
    *)
      say ""
      say "$dir is not on your PATH. Add it, for example in ~/.profile or ~/.zshrc:"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac
  say ""
  server="${OPNGW_SERVER:-$DEFAULT_SERVER}"
  server="${server%/}"
  if [ -z "$server" ]; then
    say "Next: opngw login   (self-hosted: opngw login --server https://<your-console>)"
  elif remember_server "$server"; then
    say "Remembered $server in $(config_dir)/config.json"
    say "Next: opngw login"
  else
    say "Next: opngw login --server $server"
  fi
}

# Everything runs from main, so a partly downloaded script does nothing.
main "$@"
