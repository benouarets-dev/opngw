#!/usr/bin/env bash
# Installs Pebble (Let's Encrypt's ACME test server) and its DNS test server into .tools/pebble,
# with the test certificates of the Pebble repository. Idempotent; needs Go (brew install go).
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=v2.10.3
DEST=.tools/pebble
[ -x "$DEST/bin/pebble" ] && [ -x "$DEST/bin/pebble-challtestsrv" ] && [ -f "$DEST/certs/pebble.minica.pem" ] && exit 0

command -v go >/dev/null || { echo "Go is required to install Pebble: brew install go" >&2; exit 1; }
mkdir -p "$DEST/bin" "$DEST/certs"
export GOBIN="$PWD/$DEST/bin" GOMODCACHE="$PWD/$DEST/gomod" GOFLAGS=-modcacherw
go install "github.com/letsencrypt/pebble/v2/cmd/pebble@$VERSION"
go install "github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@$VERSION"
SRC="$DEST/gomod/github.com/letsencrypt/pebble/v2@$VERSION/test/certs"
cp "$SRC/pebble.minica.pem" "$DEST/certs/"
cp "$SRC/localhost/cert.pem" "$DEST/certs/localhost.pem"
cp "$SRC/localhost/key.pem" "$DEST/certs/localhost-key.pem"
rm -rf "$DEST/gomod"
echo "Pebble $VERSION installed in $DEST"
