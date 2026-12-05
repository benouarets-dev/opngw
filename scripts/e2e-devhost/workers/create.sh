#!/bin/sh
# Creates a Workers project with create-cloudflare (step workers of scripts/e2e-devhost.sh,
# ADR-0122): `create.sh <name> <C3 arguments…>` in a node image, C3_VERSION set. C3 runs in a
# terminal whose remaining prompts get Enter (a carriage return: their defaults), as C3's own e2e
# tests answer them, within 15 minutes;
# the installed dependencies are dropped (the build installs them again from the lock file).
set -u
name=$1
shift
git config --global user.email e2e@example.com
git config --global user.name e2e
# ANSWER: what a prompt without a default gets (C3's e2e answers Gatsby's template question "n").
(while sleep 3; do printf '%s\r' "${ANSWER:-}"; done) | timeout 900 script -qec "npx -y create-cloudflare@$C3_VERSION $name $*" /dev/null
found=""
for f in wrangler.json wrangler.jsonc wrangler.toml; do
  [ -f "$name/$f" ] && found=$f
done
[ -n "$found" ] || {
  echo "create.sh: $name has no Wrangler file" >&2
  exit 1
}
rm -rf "$name/node_modules"
