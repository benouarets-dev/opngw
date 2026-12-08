#!/usr/bin/env bash
# Complete single-host installer for opngw (expandable to external gateway & edge nodes).
#
# The opngw gateway owns ports 80 and 443 and serves the consoles on their domains with
# certificates from opngw's own ACME client; no other reverse proxy is involved. Per console you
# can opt out (for example when exposing it through NetBird Reverse Proxy); it is then only bound
# to a local address.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- \
#     --domain example.com --acme-email ops@example.com   # fetches the repository first
#   ./install.sh                                  # interactive setup
#   ./install.sh --non-interactive \
#     --domain example.com \
#     --acme-email ops@example.com \
#     --no-platform-letsencrypt                   # opt out of Let's Encrypt for platform console
#   ./install.sh --update                         # newest release of the channel (final, beta, dev)
#   ./install.sh --update --version v0.1.11       # exactly this release
#
# Without GitHub (a mirror of the repository and a release feed of your own, e.g. a lab):
#   OPNGW_DIR=/opt/opngw ./install.sh --repo-url git://mirror.example/opngw.git \
#     --releases-api https://feed.example/api/releases --registry registry.example/opngw ...

set -euo pipefail

# Defaults of the release source; --releases-api and --repo-url (kept in .env) replace them.
DEFAULT_RELEASES_API="https://api.github.com/repos/benouarets-dev/opngw/releases"
DEFAULT_REPO_URL="https://github.com/benouarets-dev/opngw.git"

# --version, --channel and the release source decide which release is fetched from where, before
# the options are read in full.
INSTALL_VERSION="${INSTALL_VERSION:-}"
CHANNEL_FLAG=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[i]}" in
    --version) INSTALL_VERSION="${args[i + 1]:-}" ;;
    --channel) CHANNEL_FLAG="${args[i + 1]:-}" ;;
    --releases-api) OPNGW_RELEASES_API="${args[i + 1]:-}" ;;
    --repo-url) OPNGW_REPO_URL="${args[i + 1]:-}" ;;
  esac
done
if [[ -n "$INSTALL_VERSION" ]]; then
  if [[ ! "$INSTALL_VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "Error: --version needs a release such as v0.1.11 or v0.2.0-beta.1." >&2
    exit 1
  fi
  INSTALL_VERSION="v${INSTALL_VERSION#v}"
fi

# The highest version (semver order, a release above its prereleases) of the tags on standard input.
semver_max() {
  awk '
    function cmp_ids(a, b,   na, nb, i, x, y, xn, yn) {
      na = split(a, A, "."); nb = split(b, B, ".")
      for (i = 1; i <= na && i <= nb; i++) {
        x = A[i]; y = B[i]; xn = (x ~ /^[0-9]+$/); yn = (y ~ /^[0-9]+$/)
        if (xn && yn) { if (x + 0 != y + 0) return (x + 0 < y + 0) ? -1 : 1 }
        else if (xn) return -1
        else if (yn) return 1
        else if (x != y) return (x < y) ? -1 : 1
      }
      return (na < nb) ? -1 : (na > nb) ? 1 : 0
    }
    function cmp(a, b,   ca, cb, pa, pb, r) {
      sub(/^v/, "", a); sub(/^v/, "", b)
      ca = a; pa = ""; if (index(a, "-")) { ca = substr(a, 1, index(a, "-") - 1); pa = substr(a, index(a, "-") + 1) }
      cb = b; pb = ""; if (index(b, "-")) { cb = substr(b, 1, index(b, "-") - 1); pb = substr(b, index(b, "-") + 1) }
      r = cmp_ids(ca, cb)
      if (r != 0) return r
      if (pa == "" && pb == "") return 0
      if (pa == "") return 1
      if (pb == "") return -1
      return cmp_ids(pa, pb)
    }
    /^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/ { if (best == "" || cmp($0, best) > 0) best = $0 }
    END { if (best != "") print best }
  '
}

# Tags of the published releases of a channel (GitHub releases API on standard input): `final`
# final releases only, `beta` prereleases as well except dev builds (vX.Y.Z-dev.N), `dev` every
# release; drafts never.
channel_tags() { # channel
  # shellcheck disable=SC2020 # three characters, each to a newline
  tr ',{}' '\n\n\n' | awk -v channel="$1" '
    /^ *"tag_name": *"/ { tag = $0; sub(/^ *"tag_name": *"/, "", tag); sub(/".*/, "", tag); draft = 0 }
    /^ *"draft": *true/ { draft = 1 }
    /^ *"prerelease": *(true|false)/ {
      if (tag != "" && !draft && (channel == "dev" || (channel == "beta" && tag !~ /-dev\./) || $0 ~ /false/)) print tag
      tag = ""
    }'
}

# The newest release of a channel.
newest_release() { # channel
  local api="${OPNGW_RELEASES_API:-$DEFAULT_RELEASES_API}" sep="?"
  [[ "$api" != *\?* ]] || sep="&"
  { curl -fsSL "${api}${sep}per_page=50" 2>/dev/null || true; } | channel_tags "$1" | semver_max
}

# The release to install: --version, OPNGW_REF, else the newest release of the channel (its
# images are published), else main.
release_ref() { # channel
  if [[ -n "$INSTALL_VERSION" ]]; then
    echo "$INSTALL_VERSION"
    return
  fi
  if [[ -n "${OPNGW_REF:-}" ]]; then
    echo "$OPNGW_REF"
    return
  fi
  local latest
  latest="$(newest_release "${1:-final}")"
  echo "${latest:-main}"
}

# The channel of an installation: --channel, RELEASE_CHANNEL, else the one kept in its .env.
stored_channel() { # .env
  local channel="${CHANNEL_FLAG:-${RELEASE_CHANNEL:-}}"
  if [[ -z "$channel" && -f "$1" ]]; then
    channel="$(sed -n 's/^RELEASE_CHANNEL=//p' "$1" | head -n 1)"
  fi
  echo "${channel:-final}"
}

# A setting kept in an installation's .env (empty if there is none).
stored_setting() { # .env key
  [[ -f "$1" ]] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1
}

# Only the release functions (tests: OPNGW_INSTALL_FUNCTIONS=1 source install.sh).
if [[ -n "${OPNGW_INSTALL_FUNCTIONS:-}" ]]; then
  # shellcheck disable=SC2317 # reached when the script is run instead of sourced
  return 0 2>/dev/null || exit 0
fi

# Started without a checkout, e.g.
#   curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- --domain example.com
# fetch the repository (OPNGW_DIR, default ~/opngw; the release from release_ref) and continue there.
SELF_DIR="$(dirname "${BASH_SOURCE[0]:-.}")"
if [[ ! -f "${SELF_DIR}/docker-compose.yml" || ! -f "${SELF_DIR}/deploy/docker/Dockerfile" ]]; then
  OPNGW_DIR="${OPNGW_DIR:-${HOME}/opngw}"
  as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
  if ! command -v git >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      as_root apt-get update -qq && as_root apt-get install -y -qq git ca-certificates curl openssl
    else
      echo "Error: git is required to fetch opngw." >&2
      exit 1
    fi
  fi
  OPNGW_RELEASES_API="${OPNGW_RELEASES_API:-$(stored_setting "${OPNGW_DIR}/.env" OPNGW_RELEASES_API)}"
  OPNGW_REPO_URL="${OPNGW_REPO_URL:-$(stored_setting "${OPNGW_DIR}/.env" OPNGW_REPO_URL)}"
  OPNGW_REF="$(release_ref "$(stored_channel "${OPNGW_DIR}/.env")")"
  if [[ -d "${OPNGW_DIR}/.git" ]]; then
    [[ -z "${OPNGW_REPO_URL:-}" ]] || git -C "$OPNGW_DIR" remote set-url origin "$OPNGW_REPO_URL"
    echo "Updating ${OPNGW_DIR} (${OPNGW_REF})..."
    git -C "$OPNGW_DIR" fetch -q --depth 1 origin "$OPNGW_REF"
    git -C "$OPNGW_DIR" checkout -q FETCH_HEAD
  else
    echo "Fetching opngw (${OPNGW_REF}) into ${OPNGW_DIR}..."
    git clone -q --depth 1 --branch "$OPNGW_REF" "${OPNGW_REPO_URL:-$DEFAULT_REPO_URL}" "$OPNGW_DIR"
  fi
  # The release this checkout is (it names the images); exported only when it is one.
  [[ "$OPNGW_REF" == "main" ]] || export OPNGW_RELEASE="$OPNGW_REF"
  # Piped into bash, standard input is the script: questions read from the terminal instead.
  if [[ ! -t 0 ]] && { : </dev/tty; } 2>/dev/null; then
    OPNGW_FETCHED=1 exec bash "${OPNGW_DIR}/install.sh" "$@" </dev/tty
  fi
  OPNGW_FETCHED=1 exec bash "${OPNGW_DIR}/install.sh" "$@"
fi

ROOT_DIR="$(cd "$SELF_DIR" && pwd)"
ENV_FILE="${ROOT_DIR}/.env"

# Settings of an earlier run (.env) are the defaults of this one; the environment and flags win.
SETTINGS=(BASE_DOMAIN CONSOLE_DOMAIN PLATFORM_DOMAIN STORAGE_DOMAIN DATABASE_DOMAIN REGISTRY_DOMAIN SYNC_HOST
  ACME_EMAIL REGION CONSOLE_LETSENCRYPT PLATFORM_LETSENCRYPT CONSOLE_BIND PLATFORM_BIND SYNC_BIND
  EDGE_LISTENER_BIND BUILD_IMAGES OPNGW_SUBNET OPNGW_BRIDGE_ADDRESS
  OPNGW_TENANT_SUBNETS OPNGW_ALLOW_REGISTRIES ACME_STAGING RELEASE_CHANNEL OPNGW_REGISTRY
  BUILDKIT_MODE OPNGW_RELEASES_API OPNGW_REPO_URL
  ACME_DIRECTORY_URL INTERNAL_ACME INTERNAL_ACME_DOMAINS INTERNAL_ACME_RESOLVER INTERNAL_ACME_BIND
  AUTO_UPDATES AUTO_UPDATE_INTERVAL PUBLIC_BUCKET_DOMAIN TRUSTED_DOMAINS TECHNITIUM_URLS
  DNS_UPSTREAMS INTERNAL_DNS
  MAIL_HOSTNAME EMAIL_RELAY EMAIL_RELAY_TLS EMAIL_SPF SMTP_BIND
  CONTROL_DATABASE_URL CONTROL_POSTGRES CONTROL_REPLICAS STREAM_HOST APPLE_APP_IDS
  PUSH_PROVIDER APNS_KEY_FILE APNS_KEY_ID APNS_TEAM_ID APNS_TOPICS PUSH_RELAY_URL
  MFA_REQUIRED_FOR_ADMINS SANDBOX SANDBOX_POLICY ORG_SELF_SERVICE ORG_MAX_PER_USER)
if [[ -f "$ENV_FILE" ]]; then
  while IFS='=' read -r key value; do
    for setting in "${SETTINGS[@]}"; do
      if [[ "$key" == "$setting" && -z "${!key+x}" ]]; then
        printf -v "$key" '%s' "$value"
      fi
    done
  done <"$ENV_FILE"
fi
# Installations from before these settings were kept: take them from the generated configuration.
CONFIG_DIR="${ROOT_DIR}/.opngw/config"
from_config() { # file sed-expression
  { sed -n "$2" "${CONFIG_DIR}/$1" 2>/dev/null || true; } | head -n 1
}
[[ -n "${BASE_DOMAIN+x}" ]] || BASE_DOMAIN="$(from_config control.toml 's/^rp_id = "\(.*\)"$/\1/p')"
[[ -n "${ACME_EMAIL+x}" ]] || ACME_EMAIL="$(from_config control.toml 's/^contact = \["mailto:\(.*\)"\]$/\1/p')"
[[ -n "${SYNC_HOST+x}" ]] || SYNC_HOST="$(from_config control.toml 's/^names = \["control", "\(.*\)"\]$/\1/p')"
[[ -n "${REGION+x}" ]] || REGION="$(from_config gateway.toml 's/^region = "\(.*\)"$/\1/p')"
# A value set by hand in control.toml survives too: an update must never switch the sign-in
# approval back on behind the operator's back (that would lock out admins without an app).
[[ -n "${MFA_REQUIRED_FOR_ADMINS+x}" ]] || MFA_REQUIRED_FOR_ADMINS="$(from_config control.toml 's/^required_for_admins = \(true\|false\)$/\1/p')"
# The same for self-service organizations (ADR-0165): an update never opens or closes it.
[[ -n "${ORG_SELF_SERVICE+x}" ]] || ORG_SELF_SERVICE="$(from_config control.toml 's/^self_service = \(true\|false\)$/\1/p')"
[[ -n "${ORG_MAX_PER_USER+x}" ]] || ORG_MAX_PER_USER="$(from_config control.toml 's/^max_per_user = \([0-9]*\)$/\1/p')"

# Defaults (override via flags or environment variables)
BASE_DOMAIN="${BASE_DOMAIN:-}"
CONSOLE_DOMAIN="${CONSOLE_DOMAIN:-}"
PLATFORM_DOMAIN="${PLATFORM_DOMAIN:-}"
STORAGE_DOMAIN="${STORAGE_DOMAIN:-}"
DATABASE_DOMAIN="${DATABASE_DOMAIN:-}"
REGISTRY_DOMAIN="${REGISTRY_DOMAIN:-}"
# Parent of the buckets' managed public URLs (ADR-0127); empty: custom domains only.
PUBLIC_BUCKET_DOMAIN="${PUBLIC_BUCKET_DOMAIN:-}"
# Host of Stream's playback, upload URLs and transcoder job API (ADR-0131); empty: no Stream host.
STREAM_HOST="${STREAM_HOST:-}"
# <team id>.<bundle id> of the opngw iOS app, comma separated: the tenant console serves them as
# /.well-known/apple-app-site-association (Universal Links); empty: no association.
APPLE_APP_IDS="${APPLE_APP_IDS:-}"
# Push to the mobile apps (ADR-0163 §3): relay (apn.opngw.com, the published apps), apns (own .p8
# key: a path inside the control data volume, never read or copied by this script) or none.
PUSH_PROVIDER="${PUSH_PROVIDER:-relay}"
APNS_KEY_FILE="${APNS_KEY_FILE:-}"
APNS_KEY_ID="${APNS_KEY_ID:-}"
APNS_TEAM_ID="${APNS_TEAM_ID:-}"
APNS_TOPICS="${APNS_TOPICS:-com.opngw.app,com.opngw.authenticator}"
PUSH_RELAY_URL="${PUSH_RELAY_URL:-https://apn.opngw.com}"
# Sign-in approval in the opngw app (ADR-0163 §5) required for platform admins and organization
# owners/admins; true unless a flag, the environment, .env or control.toml says otherwise.
MFA_REQUIRED_FOR_ADMINS="${MFA_REQUIRED_FOR_ADMINS:-true}"
# People create organizations themselves through the tenant API and the CLI (ADR-0165); false unless a flag, the
# environment, .env or control.toml says otherwise. Empty limit: no limit per person.
ORG_SELF_SERVICE="${ORG_SELF_SERVICE:-false}"
ORG_MAX_PER_USER="${ORG_MAX_PER_USER:-}"
SYNC_HOST="${SYNC_HOST:-}"
ACME_EMAIL="${ACME_EMAIL:-}"
REGION="${REGION:-eu}"
CONSOLE_LETSENCRYPT="${CONSOLE_LETSENCRYPT:-true}"
PLATFORM_LETSENCRYPT="${PLATFORM_LETSENCRYPT:-true}"
CONSOLE_BIND="${CONSOLE_BIND:-127.0.0.1:3000}"
PLATFORM_BIND="${PLATFORM_BIND:-127.0.0.1:3001}"
SYNC_BIND="${SYNC_BIND:-0.0.0.0:8444}"
EDGE_LISTENER_BIND="${EDGE_LISTENER_BIND:-0.0.0.0:8445}"
# Mail (ADR-0157): inbound on the gateway for routing domains, sending through a relay or the
# own MTA. Off unless --mail-hostname or --email-relay is given.
MAIL_HOSTNAME="${MAIL_HOSTNAME:-}"
EMAIL_RELAY="${EMAIL_RELAY:-}"
EMAIL_RELAY_TLS="${EMAIL_RELAY_TLS:-starttls}"
EMAIL_SPF="${EMAIL_SPF:-}"
SMTP_BIND="${SMTP_BIND:-}"
# Images: the published ones of this release (default), or built from source with --build.
OPNGW_REGISTRY="${OPNGW_REGISTRY:-}"
OPNGW_TAG="${OPNGW_TAG:-}"
BUILD_IMAGES="${BUILD_IMAGES:-false}"
NON_INTERACTIVE="${NON_INTERACTIVE:-false}"
UPDATE="${UPDATE:-false}"
CONFIGURE_ONLY="false"
# workerd for isolate hosts (ADR-0086): resolved from the release below unless given.
OPNGW_WORKERD_IMAGE="${OPNGW_WORKERD_IMAGE:-}"
# Object storage and SQLite are reached through bindings inside the installation (ADR-0083);
# these publish them as platform routes as well, for tools outside it. Not kept for --update.
PUBLIC_STORAGE="false"
PUBLIC_DATABASE="false"
INSTALL_DOCKER="${INSTALL_DOCKER:-false}"
OPNGW_SUBNET="${OPNGW_SUBNET:-10.233.0.0/24}"
OPNGW_BRIDGE_ADDRESS="${OPNGW_BRIDGE_ADDRESS:-10.233.0.1}"
OPNGW_TENANT_SUBNETS="${OPNGW_TENANT_SUBNETS:-10.234.0.0/16}"
OPNGW_ALLOW_REGISTRIES="${OPNGW_ALLOW_REGISTRIES:-localhost:5000,docker.io/library}"
ACME_STAGING="${ACME_STAGING:-false}"
# BuildKit runs rootless (default). `privileged` is for hosts where rootless BuildKit cannot create
# its user namespace, e.g. an unprivileged LXC container: a privileged BuildKit container is root
# on the host if it is compromised, so it is a deviation from a production setup.
BUILDKIT_MODE="${BUILDKIT_MODE:-rootless}"
# gVisor for hosted components (ADR-0169): `gvisor` installs the pinned runsc below into the
# Docker Engine as runtime `runsc`; the runner probes it and runs `isolation: sandboxed`
# components under it. SANDBOX_POLICY is [hosting] sandbox: available, required or preferred.
SANDBOX="${SANDBOX:-off}"
SANDBOX_POLICY="${SANDBOX_POLICY:-available}"
# The gVisor release and the SHA-256 of its tarballs: the one place it is pinned
# (scripts/gvisor-bump.sh <release> renews the three lines).
GVISOR_RELEASE="20261130.0"
GVISOR_SHA256_X86_64="8a03eb66fc443b291538a7c296e71968c617856eaf647838d35b5d1bf7372db5"
GVISOR_SHA256_AARCH64="5e386e3a10e19f37c960ff157e72518523ed3af67d2b4b9d9822b88412bb9c9f"
# Where releases come from: the releases API (GitHub's format) and the repository; empty: GitHub.
OPNGW_RELEASES_API="${OPNGW_RELEASES_API:-}"
OPNGW_REPO_URL="${OPNGW_REPO_URL:-}"
# Another ACME directory than Let's Encrypt (a private CA), and the PEM file with the root of its
# TLS certificate; the file is copied into the configuration (W1 of the lab plan, ADR-0114).
ACME_DIRECTORY_URL="${ACME_DIRECTORY_URL:-}"
ACME_CA_BUNDLE="${ACME_CA_BUNDLE:-}"
# The installation's own platform ACME directory (ADR-0114): certificates from its own PKI after
# HTTP-01/DNS-01 validation, for private and air-gapped installations without a public CA.
INTERNAL_ACME="${INTERNAL_ACME:-false}"
INTERNAL_ACME_DOMAINS="${INTERNAL_ACME_DOMAINS:-}"
INTERNAL_ACME_RESOLVER="${INTERNAL_ACME_RESOLVER:-}"
INTERNAL_ACME_BIND="${INTERNAL_ACME_BIND:-127.0.0.1:8446}"
# Domains verified by installation trust (ADR-0115 §5): user directory, organization and bucket
# domains at or below these suffixes need no TXT record. Lab and private installations only.
TRUSTED_DOMAINS="${TRUSTED_DOMAINS:-}"
# Technitium DNS Servers tenants may use as DNS provider (ADR-0116): comma-separated base URL
# prefixes for [dns.technitium] allowed_urls; empty: Technitium providers are refused.
TECHNITIUM_URLS="${TECHNITIUM_URLS:-}"
# Internal DNS (ADR-0118 addendum 2026-12-06): the resolver every workload of the runner uses
# forwards to these (comma separated, `ip` or `ip:port`); empty: Cloudflare (1.1.1.1, 1.0.0.1 and
# their IPv6 addresses); `system`: the host's resolvers. INTERNAL_DNS=false turns it off.
DNS_UPSTREAMS="${DNS_UPSTREAMS:-}"
INTERNAL_DNS="${INTERNAL_DNS:-true}"
# Control plane database (ADR-0150/0151): SQLite by default; an external PostgreSQL URL or a
# bundled postgres:17 service; several control plane instances need PostgreSQL.
CONTROL_DATABASE_URL="${CONTROL_DATABASE_URL:-}"
CONTROL_POSTGRES="${CONTROL_POSTGRES:-false}"
CONTROL_REPLICAS="${CONTROL_REPLICAS:-1}"
# Release channel of updates: final releases only, prereleases (betas) as well, or also dev builds
# (ADR-0079 and its addendum).
RELEASE_CHANNEL="${CHANNEL_FLAG:-${RELEASE_CHANNEL:-final}}"
# Automatic updates with a health gate and rollback (ADR-0079 addendum): the default until the
# platform console switches them; how often (seconds) the control plane looks for a release.
AUTO_UPDATES="${AUTO_UPDATES:-off}"
AUTO_UPDATE_INTERVAL="${AUTO_UPDATE_INTERVAL:-900}"
# Set by the updater container: it recreates every service except itself (ADR-0079).
OPNGW_UPDATER="${OPNGW_UPDATER:-}"

usage() {
  cat <<'EOF'
opngw single-host installer

Options:
  --domain <domain>               Base parent domain (sets app.<d>, admin.<d>, rp_id)
  --console-domain <fqdn>         Tenant console domain (default: app.<domain>)
  --platform-domain <fqdn>        Platform console (admin) domain (default: admin.<domain>)
  --storage-domain <fqdn>         S3 endpoint of the object storage (default: s3.<domain>)
  --database-domain <fqdn>        Query API of the SQLite databases (default: db.<domain>)
  --public-storage                Publish the object storage on the storage domain (for tools
                                  outside the installation; applications use bindings); give it
                                  again with --update to keep it
  --public-database               Publish the SQLite query API on the database domain (likewise)
  --public-bucket-domain <fqdn>   Managed public URLs of buckets, https://<bucket id>.<fqdn>
                                  (needs a wildcard DNS record *.<fqdn>; custom domains of
                                  buckets work without it)
  --stream-host <fqdn>            Stream (ADR-0131): playback, upload URLs and the transcoders'
                                  job API on this host, transcoding with the release's
                                  opngw-transcoder image (kept; needs a DNS record pointing at
                                  this host, e.g. a wildcard record of the base domain)
  --apple-app-ids <list>          App IDs of the opngw iOS app (<team id>.<bundle id>, comma
                                  separated, e.g. 4RBG3Z66U3.com.opngw.app): the tenant console
                                  serves them as /.well-known/apple-app-site-association so the
                                  app opens its device, grant and GitHub return links (kept)
  --push-provider <p>             Push to the mobile apps (ADR-0163): relay (default; through
                                  apn.opngw.com for the published apps), apns (own APNs key, see
                                  below) or none (kept)
  --apns-key-file <path>          The APNs .p8 key as a path inside the control data volume, e.g.
                                  /var/lib/opngw/apns/AuthKey.p8 (mode 600, owner 65532); the
                                  script never reads or copies it (kept)
  --apns-key-id <id>              Its key id (10 characters, kept)
  --apns-team-id <id>             The Apple team id (10 characters, kept)
  --apns-topics <list>            Bundle ids devices may register with, comma separated (default:
                                  com.opngw.app,com.opngw.authenticator; kept)
  --push-relay-url <url>          The push relay (default https://apn.opngw.com, kept)
  --mfa-required-for-admins <b>   true (default) or false: platform admins and organization
                                  owners/admins must approve console sign-ins in the opngw app
                                  (kept; also kept from a hand-edited control.toml)
  --org-self-service <b>          true or false (default): signed-in people create organizations
                                  themselves (tenant API, opngw org create); platform admins
                                  always can in the platform console (kept, also from control.toml)
  --org-max-per-user <n>          Organizations one person may own through self-service (default:
                                  no limit; kept)
  --registry-domain <fqdn>        Image registry of the organizations (default: registry.<domain>)
  --database-url <url>            Control plane database on an external PostgreSQL 14+
                                  (postgres://user:password@host:5432/db; default: SQLite)
  --postgres                      Control plane database on a bundled postgres:17 service
                                  (password generated into .env)
  --control-replicas <n>          Control plane instances (default 1; more need --database-url
                                  or --postgres; one runs the background jobs, ADR-0151)
  --sync-host <host-or-ip>        External hostname or IP for external nodes to reach Sync (:8444)
  --acme-email <email>            Email for Let's Encrypt (required when ACME/LE is enabled)
  --region <name>                 Region label for this host's gateway (default: eu)
  --no-console-letsencrypt        Do not serve the tenant console through the gateway (e.g. NetBird)
  --no-platform-letsencrypt       Do not serve the platform console through the gateway (e.g. NetBird)
  --console-bind <ip:port>        Host bind for tenant console (default: 127.0.0.1:3000)
  --platform-bind <ip:port>       Host bind for platform console (default: 127.0.0.1:3001)
  --sync-bind <ip:port>           Host bind for Sync API (default: 0.0.0.0:8444)
  --edge-listener-bind <ip:port>  Host bind for gateway edge listener (default: 0.0.0.0:8445)
  --mail-hostname <fqdn>          Receive mail for the tenants' routing domains on this host
                                  (ADR-0157): the gateway's SMTP listener on port 25 with this
                                  name, the MX target of every routing domain. Needs port 25
                                  open from the Internet and an A record for the name
  --email-relay <host:port>       Send application mail through this SMTP relay instead of
                                  delivering it directly (direct delivery needs egress IPs
                                  with reverse DNS and outbound port 25; ADR-0123)
  --email-relay-tls <mode>        starttls (default), tls or none (only for a local test relay
                                  such as Mailpit); relay credentials go into control.toml
  --email-spf <mechanisms>        SPF mechanisms of the sending servers for the return-path
                                  records, e.g. "include:spf.relay.example" (default:
                                  a:<mail hostname>)
  --smtp-bind <ip:port>           Host bind of the SMTP listener (default: 0.0.0.0:25 with
                                  --mail-hostname, else 127.0.0.1:2525)
  --build                         Build the images from source instead of pulling the published
                                  ones (slower; needs several GB of memory)
  --no-build                      Pull the published images (default)
  --configure-only                Write the configuration, keys and host firewall, then stop:
                                  neither pull, build nor start (images loaded by other means,
                                  e.g. scripts/e2e-devhost.sh; start with docker compose up)
  --registry <prefix>             Image registry prefix (default: ghcr.io/benouarets-dev/opngw,
                                  with --build: opngw)
  --tag <tag>                     Image tag (default: this release's version, with --build: local)
  --acme-staging                  Use Let's Encrypt staging directory (testing)
  --sandbox <off|gvisor>          gvisor: install gVisor (runsc, the pinned release) into the
                                  Docker Engine, so components with isolation: sandboxed run
                                  under it (kept; default: off)
  --sandbox-policy <available|required|preferred>
                                  When components run under gVisor: when the manifest asks
                                  (available, default), always (required), or when it asks and
                                  on the default runtime while no runner has it (preferred); kept
  --role builder                  Set up this host as a builder node only (ADR-0167): rootless
                                  BuildKit and `opngw-agent build`, nothing else; needs --join,
                                  --join-ca and a setup key of the role builder
  --join <url>                    Sync API of the control plane (https://host:8444), --role builder
  --join-ca <file>                The control plane's sync-ca.pem, --role builder
  --setup-key-file <file>         File with the builder setup key (or OPNGW_SETUP_KEY in the
                                  environment; never on the command line), --role builder
  --node-name <name>              Name the builder suggests when it enrolls, --role builder
  --registry-auth <file>          The builder's login for the installation's registry
                                  ({"host:port": {"username": "…", "password": "…"}}), --role builder
  --registry-ca <file>            CA BuildKit trusts for the installation's registry, --role builder
  --agent-image <image>           The agent image of the builder (default:
                                  ghcr.io/benouarets-dev/opngw/agent:<release>), --role builder
  --buildkit <rootless|privileged>
                                  How BuildKit runs (default: rootless). privileged only where
                                  rootless BuildKit cannot work (e.g. an LXC container); kept
  --acme-directory <url>          ACME directory of another CA than Let's Encrypt (https; e.g. a
                                  private CA); no contact email is required then
  --acme-ca-bundle <file>         PEM file with the root CA of that directory's TLS certificate
                                  (copied into the configuration and mounted into control)
  --internal-acme                 Serve this installation's own ACME directory (ADR-0114) and use
                                  it for the gateway's certificates: no public CA needed; clients
                                  trust the installation's root CA
  --internal-acme-domains <list>  Domains it issues for, comma separated (default: --domain)
  --internal-acme-resolver <ip:port>
                                  DNS server for HTTP-01/DNS-01 validation (default: the
                                  container's resolver)
  --internal-acme-bind <ip:port>  Host bind of the ACME directory (default: 127.0.0.1:8446; use
                                  the LAN address for other clients such as Caddy)
  --trusted-domains <list>        Domain suffixes verified without a TXT record, comma separated
                                  (lab and private installations, e.g. app.lab,opngw.lab; kept)
  --technitium-urls <list>        Technitium DNS Servers tenants may use as DNS provider, comma
                                  separated base URLs (e.g. http://10.0.0.10:5380/); kept by
                                  later runs. Without it Technitium providers are refused
  --dns-upstreams <list|system>   Resolvers the internal DNS forwards to, comma separated ip or
                                  ip:port (at most 4; e.g. a LAN resolver 10.0.0.10); `system`
                                  for the host's; default Cloudflare 1.1.1.1/1.0.0.1; kept
  --no-internal-dns               No internal DNS resolver for the runner's workloads (they use
                                  Docker's and the host's resolvers); kept by later runs
  --internal-dns                  Turn the internal DNS on again after --no-internal-dns
  --install-docker                Install Docker Engine (Ubuntu/Debian) without asking
  --allow-registries <list>       Image repositories the runner may pull from, comma separated
                                  (default: localhost:5000,docker.io/library); opngw's
                                  PostgreSQL images of the release are always allowed
  --non-interactive               Fail instead of prompting for missing required values
  --update                        Update an installation: fetch the newest release of the
                                  channel, keep every setting of the last run, pull (or
                                  rebuild) and restart (no questions)
  --version <tag>                 Install or update to exactly this release (e.g. v0.1.11)
  --releases-api <url>            Releases API to find releases in (GitHub's format; default:
                                  GitHub's), for mirrors and installations without GitHub; kept
  --repo-url <url>                Git repository releases are fetched from (default: GitHub's
                                  benouarets-dev/opngw); kept
  --channel <final|beta|dev>      Release channel of updates (kept for later runs; default:
                                  final); beta also offers prereleases (vX.Y.Z-beta.N), dev
                                  also dev builds (vX.Y.Z-dev.N, e.g. of a lab feed)
  --auto-updates <on|off>         Install new releases of the channel automatically, with a
                                  health gate and a rollback (kept; default: off; the platform
                                  console can switch it)
  --auto-update-interval <secs>   How often automatic updates look for a release (kept;
                                  default: 900)
  -h, --help                      Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) BASE_DOMAIN="$2"; shift 2 ;;
    --console-domain) CONSOLE_DOMAIN="$2"; shift 2 ;;
    --platform-domain) PLATFORM_DOMAIN="$2"; shift 2 ;;
    --storage-domain) STORAGE_DOMAIN="$2"; shift 2 ;;
    --database-domain) DATABASE_DOMAIN="$2"; shift 2 ;;
    --public-storage) PUBLIC_STORAGE="true"; shift ;;
    --public-database) PUBLIC_DATABASE="true"; shift ;;
    --public-bucket-domain) PUBLIC_BUCKET_DOMAIN="$2"; shift 2 ;;
    --registry-domain) REGISTRY_DOMAIN="$2"; shift 2 ;;
    --stream-host) STREAM_HOST="$2"; shift 2 ;;
    --apple-app-ids) APPLE_APP_IDS="$2"; shift 2 ;;
    --push-provider) PUSH_PROVIDER="$2"; shift 2 ;;
    --apns-key-file) APNS_KEY_FILE="$2"; shift 2 ;;
    --apns-key-id) APNS_KEY_ID="$2"; shift 2 ;;
    --apns-team-id) APNS_TEAM_ID="$2"; shift 2 ;;
    --apns-topics) APNS_TOPICS="$2"; shift 2 ;;
    --push-relay-url) PUSH_RELAY_URL="$2"; shift 2 ;;
    --mfa-required-for-admins) MFA_REQUIRED_FOR_ADMINS="$2"; shift 2 ;;
    --org-self-service) ORG_SELF_SERVICE="$2"; shift 2 ;;
    --org-max-per-user) ORG_MAX_PER_USER="$2"; shift 2 ;;
    --sync-host) SYNC_HOST="$2"; shift 2 ;;
    --acme-email) ACME_EMAIL="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --no-console-letsencrypt) CONSOLE_LETSENCRYPT="false"; shift ;;
    --no-platform-letsencrypt) PLATFORM_LETSENCRYPT="false"; shift ;;
    --console-bind) CONSOLE_BIND="$2"; shift 2 ;;
    --platform-bind) PLATFORM_BIND="$2"; shift 2 ;;
    --sync-bind) SYNC_BIND="$2"; shift 2 ;;
    --edge-listener-bind) EDGE_LISTENER_BIND="$2"; shift 2 ;;
    --mail-hostname) MAIL_HOSTNAME="$2"; shift 2 ;;
    --email-relay) EMAIL_RELAY="$2"; shift 2 ;;
    --email-relay-tls) EMAIL_RELAY_TLS="$2"; shift 2 ;;
    --email-spf) EMAIL_SPF="$2"; shift 2 ;;
    --smtp-bind) SMTP_BIND="$2"; shift 2 ;;
    --registry) OPNGW_REGISTRY="$2"; shift 2 ;;
    --tag) OPNGW_TAG="$2"; shift 2 ;;
    --build) BUILD_IMAGES="true"; shift ;;
    --no-build) BUILD_IMAGES="false"; shift ;;
    --configure-only) CONFIGURE_ONLY="true"; shift ;;
    --acme-staging) ACME_STAGING="true"; shift ;;
    --buildkit) BUILDKIT_MODE="$2"; shift 2 ;;
    --sandbox) SANDBOX="$2"; shift 2 ;;
    --sandbox-policy) SANDBOX_POLICY="$2"; shift 2 ;;
    --acme-directory) ACME_DIRECTORY_URL="$2"; shift 2 ;;
    --acme-ca-bundle) ACME_CA_BUNDLE="$2"; shift 2 ;;
    --internal-acme) INTERNAL_ACME="true"; shift ;;
    --internal-acme-domains) INTERNAL_ACME_DOMAINS="$2"; shift 2 ;;
    --internal-acme-resolver) INTERNAL_ACME_RESOLVER="$2"; shift 2 ;;
    --internal-acme-bind) INTERNAL_ACME_BIND="$2"; shift 2 ;;
    --trusted-domains) TRUSTED_DOMAINS="$2"; shift 2 ;;
    --technitium-urls) TECHNITIUM_URLS="$2"; shift 2 ;;
    --dns-upstreams) DNS_UPSTREAMS="$2"; shift 2 ;;
    --no-internal-dns) INTERNAL_DNS="false"; shift ;;
    --internal-dns) INTERNAL_DNS="true"; shift ;;
    --database-url) CONTROL_DATABASE_URL="$2"; shift 2 ;;
    --postgres) CONTROL_POSTGRES="true"; shift ;;
    --control-replicas) CONTROL_REPLICAS="$2"; shift 2 ;;
    --install-docker) INSTALL_DOCKER="true"; shift ;;
    --allow-registries) OPNGW_ALLOW_REGISTRIES="$2"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE="true"; shift ;;
    --update) UPDATE="true"; NON_INTERACTIVE="true"; shift ;;
    --version) shift 2 ;;
    --channel) RELEASE_CHANNEL="$2"; shift 2 ;;
    --releases-api) OPNGW_RELEASES_API="$2"; shift 2 ;;
    --repo-url) OPNGW_REPO_URL="$2"; shift 2 ;;
    --auto-updates) AUTO_UPDATES="$2"; shift 2 ;;
    --auto-update-interval) AUTO_UPDATE_INTERVAL="$2"; shift 2 ;;
    --role) NODE_ROLE="$2"; shift 2 ;;
    --join) JOIN_ENDPOINT="$2"; shift 2 ;;
    --join-ca) JOIN_CA="$2"; shift 2 ;;
    --setup-key-file) SETUP_KEY_FILE="$2"; shift 2 ;;
    --node-name) NODE_NAME="$2"; shift 2 ;;
    --registry-auth) BUILDER_REGISTRY_AUTH="$2"; shift 2 ;;
    --registry-ca) BUILDER_REGISTRY_CA="$2"; shift 2 ;;
    --agent-image) AGENT_IMAGE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

# A builder node (ADR-0167): rootless BuildKit and `opngw-agent build` with a builder setup key,
# and nothing of the control plane. It runs its own compose project (deploy/compose/builder.yml).
install_builder() {
  if [[ ! "${JOIN_ENDPOINT:-}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]]; then
    echo "Error: --role builder needs --join https://<control host>:8444." >&2
    exit 1
  fi
  if [[ -z "${JOIN_CA:-}" || ! -f "$JOIN_CA" ]]; then
    echo "Error: --role builder needs --join-ca <the control plane's sync-ca.pem>." >&2
    exit 1
  fi
  if [[ -n "${SETUP_KEY_FILE:-}" && ! -f "$SETUP_KEY_FILE" ]]; then
    echo "Error: --setup-key-file $SETUP_KEY_FILE does not exist." >&2
    exit 1
  fi
  local dir="$ROOT_DIR/.opngw/builder"
  if [[ -z "${SETUP_KEY_FILE:-}" && -z "${OPNGW_SETUP_KEY:-}" && ! -f "$dir/setup-key" ]]; then
    echo "Error: --role builder needs a setup key of the role builder: --setup-key-file or" >&2
    echo "       OPNGW_SETUP_KEY (platform console -> Nodes -> Setup keys)." >&2
    exit 1
  fi
  if [[ -n "${NODE_NAME:-}" && ! "$NODE_NAME" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    echo "Error: --node-name must be lowercase letters, digits and -." >&2
    exit 1
  fi
  for file in "${BUILDER_REGISTRY_AUTH:-}" "${BUILDER_REGISTRY_CA:-}"; do
    if [[ -n "$file" && ! -f "$file" ]]; then
      echo "Error: $file does not exist." >&2
      exit 1
    fi
  done
  local image="${AGENT_IMAGE:-ghcr.io/benouarets-dev/opngw/agent:${INSTALL_VERSION:-latest}}"
  if [[ "${OPNGW_INSTALL_PRINT_SETTINGS:-0}" == 1 ]]; then
    # The setup key itself is never printed.
    echo "NODE_ROLE=builder"
    echo "JOIN_ENDPOINT=$JOIN_ENDPOINT"
    echo "NODE_NAME=${NODE_NAME:-}"
    echo "AGENT_IMAGE=$image"
    echo "SETUP_KEY=$([[ -n "${SETUP_KEY_FILE:-}${OPNGW_SETUP_KEY:-}" ]] && echo given || echo kept)"
    exit 0
  fi
  command -v docker >/dev/null || { echo "Error: the builder needs Docker." >&2; exit 1; }
  command -v openssl >/dev/null || { echo "Error: the builder needs openssl." >&2; exit 1; }
  umask 077
  mkdir -p "$dir/pki" "$dir/buildkit" "$dir/agent"
  # mTLS between the agent and BuildKit on this host only.
  local pki="$dir/pki"
  if [[ ! -f "$pki/ca.crt" ]]; then
    openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -keyout "$pki/ca.key" -out "$pki/ca.crt" -subj "/CN=opngw builder" 2>/dev/null
  fi
  local name san usage
  for name in buildkit runner; do
    [[ -f "$pki/$name.crt" ]] && continue
    if [[ $name == buildkit ]]; then san="DNS:buildkit"; usage=serverAuth; else san="DNS:runner"; usage=clientAuth; fi
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout "$pki/$name.key" -out "$pki/$name.csr" -subj "/CN=$name" 2>/dev/null
    openssl x509 -req -in "$pki/$name.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" \
      -CAcreateserial -days 3650 -out "$pki/$name.crt" \
      -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$san" "$usage") 2>/dev/null
    rm -f "$pki/$name.csr"
  done
  cp "$pki/ca.crt" "$pki/buildkit.crt" "$pki/buildkit.key" "$dir/buildkit/"
  {
    echo '[grpc]'
    echo '  [grpc.tls]'
    echo '    cert = "/etc/buildkit/certs/buildkit.crt"'
    echo '    key = "/etc/buildkit/certs/buildkit.key"'
    echo '    ca = "/etc/buildkit/certs/ca.crt"'
  } >"$dir/buildkit/buildkitd.toml"
  if [[ -n "${BUILDER_REGISTRY_CA:-}" ]]; then
    cp "$BUILDER_REGISTRY_CA" "$dir/buildkit/registry-ca.crt"
    local host
    host="$(jq -r 'keys[0] // empty' "${BUILDER_REGISTRY_AUTH:-/dev/null}" 2>/dev/null || true)"
    if [[ -n "$host" ]]; then
      printf '\n[registry."%s"]\n  ca = ["/etc/buildkit/certs/registry-ca.crt"]\n' "$host" \
        >>"$dir/buildkit/buildkitd.toml"
    fi
  fi
  cp "$pki/ca.crt" "$pki/runner.crt" "$pki/runner.key" "$dir/agent/"
  cp "$JOIN_CA" "$dir/agent/sync-ca.pem"
  if [[ -n "${BUILDER_REGISTRY_AUTH:-}" ]]; then
    cp "$BUILDER_REGISTRY_AUTH" "$dir/agent/registry-auth.json"
  elif [[ ! -f "$dir/agent/registry-auth.json" ]]; then
    echo '{}' >"$dir/agent/registry-auth.json"
  fi
  if [[ -n "${SETUP_KEY_FILE:-}" ]]; then
    tr -d '[:space:]' <"$SETUP_KEY_FILE" >"$dir/setup-key"
  elif [[ -n "${OPNGW_SETUP_KEY:-}" ]]; then
    printf '%s' "$OPNGW_SETUP_KEY" >"$dir/setup-key"
  fi
  cp "$dir/setup-key" "$dir/agent/setup-key"
  {
    echo "OPNGW_ENDPOINT=${JOIN_ENDPOINT%/}"
    echo "OPNGW_NODE_NAME=${NODE_NAME:-builder-$(hostname -s | tr '[:upper:]_' '[:lower:]-')}"
    echo "OPNGW_AGENT_IMAGE=$image"
    echo "BUILDKIT_APPARMOR=${BUILDKIT_APPARMOR:-unconfined}"
  } >"$dir/compose.env"
  # The agent runs as uid 65532, rootless BuildKit as uid 1000.
  if [[ $EUID -eq 0 ]]; then
    chown -R 65532:65532 "$dir/agent"
    chown -R 1000:1000 "$dir/buildkit"
  else
    sudo chown -R 65532:65532 "$dir/agent"
    sudo chown -R 1000:1000 "$dir/buildkit"
  fi
  (cd "$ROOT_DIR" && docker compose -p opngw-builder --env-file "$dir/compose.env" \
    -f deploy/compose/builder.yml up -d)
  echo "Builder node started. Approve it in the platform console (Nodes) if its setup key"
  echo "requires approval; builds move to it as soon as it is online."
}

NODE_ROLE="${NODE_ROLE:-}"
case "$NODE_ROLE" in
  "") ;;
  builder) install_builder; exit 0 ;;
  *) echo "Error: --role must be builder (the full installation needs no --role)." >&2; exit 1 ;;
esac

if [[ -n "$CONTROL_DATABASE_URL" && ! "$CONTROL_DATABASE_URL" =~ ^postgres(ql)?:// ]]; then
  echo "Error: --database-url must be a postgres:// URL (SQLite is the default without it)." >&2
  exit 1
fi
if [[ -n "$CONTROL_DATABASE_URL" && "$CONTROL_POSTGRES" == "true" ]]; then
  echo "Error: use either --database-url or --postgres." >&2
  exit 1
fi
if ! [[ "$CONTROL_REPLICAS" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --control-replicas must be a number of at least 1." >&2
  exit 1
fi
if (( CONTROL_REPLICAS > 1 )) && [[ -z "$CONTROL_DATABASE_URL" && "$CONTROL_POSTGRES" != "true" ]]; then
  echo "Error: --control-replicas $CONTROL_REPLICAS needs PostgreSQL (--database-url or --postgres);" >&2
  echo "       several instances cannot share a SQLite file (ADR-0151)." >&2
  exit 1
fi
if [[ -n "$STREAM_HOST" && ! "$STREAM_HOST" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
  echo "Error: --stream-host must be a lowercase host name (e.g. stream.example.com)." >&2
  exit 1
fi
if [[ -n "$APPLE_APP_IDS" && ! "$APPLE_APP_IDS" =~ ^[A-Z0-9]{10}\.[A-Za-z0-9.-]+(,[A-Z0-9]{10}\.[A-Za-z0-9.-]+)*$ ]]; then
  echo "Error: --apple-app-ids needs <team id>.<bundle id>, comma separated (e.g. 4RBG3Z66U3.com.opngw.app)." >&2
  exit 1
fi
case "$PUSH_PROVIDER" in
  relay|none) ;;
  apns)
    # Only the path is checked; the key itself stays unread (it lives in the control volume).
    if [[ ! "$APNS_KEY_FILE" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
      echo "Error: --push-provider apns needs --apns-key-file <absolute path inside the control volume>." >&2
      exit 1
    fi
    if [[ ! "$APNS_KEY_ID" =~ ^[A-Z0-9]{10}$ || ! "$APNS_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
      echo "Error: --push-provider apns needs --apns-key-id and --apns-team-id (10 characters each)." >&2
      exit 1
    fi
    if [[ ! "$APNS_TOPICS" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(,[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)*$ ]]; then
      echo "Error: --apns-topics needs bundle ids, comma separated (e.g. com.opngw.app,com.opngw.authenticator)." >&2
      exit 1
    fi
    ;;
  *)
    echo "Error: --push-provider must be relay, apns or none." >&2
    exit 1
    ;;
esac
if [[ "$MFA_REQUIRED_FOR_ADMINS" != "true" && "$MFA_REQUIRED_FOR_ADMINS" != "false" ]]; then
  echo "Error: --mfa-required-for-admins must be true or false." >&2
  exit 1
fi
if [[ "$SANDBOX" != "off" && "$SANDBOX" != "gvisor" ]]; then
  echo "Error: --sandbox must be off or gvisor." >&2
  exit 1
fi
case "$SANDBOX_POLICY" in
  available | required | preferred) ;;
  *)
    echo "Error: --sandbox-policy must be available, required or preferred." >&2
    exit 1
    ;;
esac
if [[ "$ORG_SELF_SERVICE" != "true" && "$ORG_SELF_SERVICE" != "false" ]]; then
  echo "Error: --org-self-service must be true or false." >&2
  exit 1
fi
if [[ -n "$ORG_MAX_PER_USER" && ! "$ORG_MAX_PER_USER" =~ ^[1-9][0-9]{0,5}$ ]]; then
  echo "Error: --org-max-per-user must be a positive number (or empty for no limit)." >&2
  exit 1
fi
# Test hook (scripts/install-settings-test.sh): print the resolved settings and stop.
if [[ "${OPNGW_INSTALL_PRINT_SETTINGS:-0}" == 1 ]]; then
  echo "MFA_REQUIRED_FOR_ADMINS=${MFA_REQUIRED_FOR_ADMINS}"
  echo "SANDBOX=${SANDBOX}"
  echo "SANDBOX_POLICY=${SANDBOX_POLICY}"
  echo "ORG_SELF_SERVICE=${ORG_SELF_SERVICE}"
  echo "ORG_MAX_PER_USER=${ORG_MAX_PER_USER}"
  exit 0
fi
if [[ ! "$PUSH_RELAY_URL" =~ ^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?$ ]]; then
  echo "Error: --push-relay-url must be an http(s) URL." >&2
  exit 1
fi
if [[ "$RELEASE_CHANNEL" != "final" && "$RELEASE_CHANNEL" != "beta" && "$RELEASE_CHANNEL" != "dev" ]]; then
  echo "Error: --channel must be final, beta or dev." >&2
  exit 1
fi
if [[ "$AUTO_UPDATES" != "on" && "$AUTO_UPDATES" != "off" ]]; then
  echo "Error: --auto-updates must be on or off." >&2
  exit 1
fi
if [[ ! "$AUTO_UPDATE_INTERVAL" =~ ^[0-9]+$ || "$AUTO_UPDATE_INTERVAL" -lt 30 ]]; then
  echo "Error: --auto-update-interval must be a number of seconds, at least 30." >&2
  exit 1
fi
if [[ "$BUILDKIT_MODE" != "rootless" && "$BUILDKIT_MODE" != "privileged" ]]; then
  echo "Error: --buildkit must be rootless or privileged." >&2
  exit 1
fi

# ACME: Let's Encrypt (default), another directory, or the installation's own (ADR-0114).
if [[ -n "$ACME_DIRECTORY_URL" ]]; then
  if [[ "$ACME_DIRECTORY_URL" != https://* ]]; then
    echo "Error: --acme-directory must be an https URL." >&2
    exit 1
  fi
  if [[ "$INTERNAL_ACME" == "true" ]]; then
    echo "Error: --acme-directory and --internal-acme exclude each other." >&2
    exit 1
  fi
  if [[ "$ACME_STAGING" == "true" ]]; then
    echo "Error: --acme-directory and --acme-staging exclude each other." >&2
    exit 1
  fi
fi
if [[ -n "$ACME_CA_BUNDLE" ]]; then
  if [[ ! -r "$ACME_CA_BUNDLE" ]] || ! grep -q -- '-----BEGIN CERTIFICATE-----' "$ACME_CA_BUNDLE"; then
    echo "Error: --acme-ca-bundle must be a readable PEM file with a certificate." >&2
    exit 1
  fi
  if [[ "$INTERNAL_ACME" == "true" ]]; then
    echo "Error: --internal-acme trusts the installation's own root; drop --acme-ca-bundle." >&2
    exit 1
  fi
fi
TECHNITIUM_SECTION=""
if [[ -n "$TECHNITIUM_URLS" ]]; then
  technitium_toml=""
  IFS=',' read -r -a technitium_urls <<<"$TECHNITIUM_URLS"
  for url in "${technitium_urls[@]}"; do
    url="${url// /}"
    [[ -z "$url" ]] && continue
    if [[ ! "$url" =~ ^https?://[A-Za-z0-9.:_-]+(/[A-Za-z0-9._~/-]*)?$ ]]; then
      echo "Error: --technitium-urls takes http(s) base URLs (e.g. http://10.0.0.10:5380/)." >&2
      exit 1
    fi
    technitium_toml+="\"${url}\", "
  done
  if [[ -n "$technitium_toml" ]]; then
    TECHNITIUM_SECTION=$'\n# Technitium DNS Servers tenants may use as DNS provider (ADR-0116); only these are called.\n[dns.technitium]\n'
    TECHNITIUM_SECTION+="allowed_urls = [${technitium_toml%, }]"$'\n'
  fi
fi
# Internal DNS upstreams (ADR-0118 addendum 2026-12-06).
DNS_UPSTREAMS_LINE='# upstreams = ["10.0.0.10"]   # default: Cloudflare; ["system"]: the host'"'"'s resolvers'
if [[ -n "$DNS_UPSTREAMS" ]]; then
  upstreams_toml=""
  IFS=',' read -r -a dns_upstreams <<<"$DNS_UPSTREAMS"
  for upstream in "${dns_upstreams[@]}"; do
    upstream="${upstream// /}"
    [[ -z "$upstream" ]] && continue
    if [[ "$upstream" != "system" && ! "$upstream" =~ ^([0-9.]+(:[0-9]+)?|[0-9a-fA-F:]+|\[[0-9a-fA-F:]+\]:[0-9]+)$ ]]; then
      echo "Error: --dns-upstreams takes ip or ip:port entries, or system (e.g. 10.0.0.10)." >&2
      exit 1
    fi
    upstreams_toml+="\"${upstream}\", "
  done
  [[ -n "$upstreams_toml" ]] && DNS_UPSTREAMS_LINE="upstreams = [${upstreams_toml%, }]"
fi
case "$INTERNAL_DNS" in
  true|false) ;;
  *) echo "Error: INTERNAL_DNS must be true or false." >&2; exit 1 ;;
esac
if [[ -n "$INTERNAL_ACME_RESOLVER" && ! "$INTERNAL_ACME_RESOLVER" =~ ^(\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]+$ ]]; then
  echo "Error: --internal-acme-resolver takes ip:port (e.g. 10.0.0.10:53)." >&2
  exit 1
fi
# A private CA needs no contact; Let's Encrypt gets one.
LETSENCRYPT="true"
[[ -n "$ACME_DIRECTORY_URL" || "$INTERNAL_ACME" == "true" ]] && LETSENCRYPT="false"

# The version of this checkout names the published images (scripts/publish.sh).
HEAD_COMMIT="$(git -C "$ROOT_DIR" rev-parse -q --verify HEAD 2>/dev/null || true)"
if [[ "$BUILD_IMAGES" == "true" ]]; then
  OPNGW_REGISTRY="${OPNGW_REGISTRY:-opngw}"
  OPNGW_TAG="${OPNGW_TAG:-local}"
else
  # The prefix of --build's local images, kept from an earlier run, is no source to pull from.
  [[ "$OPNGW_REGISTRY" != "opngw" ]] || OPNGW_REGISTRY=""
  OPNGW_REGISTRY="${OPNGW_REGISTRY:-ghcr.io/benouarets-dev/opngw}"
  # The release asked for or fetched names the images; else the one this checkout was installed
  # as (a later run without --version, as long as the checkout is the same commit); else the
  # version of this checkout.
  release="${INSTALL_VERSION:-${OPNGW_RELEASE:-}}"
  if [[ -z "$release" && -n "$HEAD_COMMIT" && "$(stored_setting "$ENV_FILE" OPNGW_RELEASE_COMMIT)" == "$HEAD_COMMIT" ]]; then
    release="$(stored_setting "$ENV_FILE" OPNGW_RELEASE)"
  fi
  if [[ ! "$release" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    release="$(sed -n 's/^version = "\(.*\)"$/\1/p' "${ROOT_DIR}/Cargo.toml" | head -n 1)"
  fi
  OPNGW_TAG="${OPNGW_TAG:-${release#v}}"
fi

if [[ "$UPDATE" == "true" ]]; then
  if [[ ! -f "$ENV_FILE" ]]; then
    echo "Error: no installation in ${ROOT_DIR} (.env is missing); run without --update first." >&2
    exit 1
  fi
  echo "Updating the installation for ${BASE_DOMAIN:-?} with the settings of the last run."
fi
# A checkout started directly with --update or --version: fetch the release (the newest of the
# channel, or the one asked for) and continue with its installer.
if [[ ( "$UPDATE" == "true" || -n "$INSTALL_VERSION" ) && -z "${OPNGW_FETCHED:-}" && -d "${ROOT_DIR}/.git" ]]; then
  OPNGW_REF="$(release_ref "$RELEASE_CHANNEL")"
  echo "Fetching opngw ${OPNGW_REF} (channel ${RELEASE_CHANNEL}) into ${ROOT_DIR}..."
  [[ -z "$OPNGW_REPO_URL" ]] || git -C "$ROOT_DIR" remote set-url origin "$OPNGW_REPO_URL"
  git -C "$ROOT_DIR" fetch -q --depth 1 origin "$OPNGW_REF"
  git -C "$ROOT_DIR" checkout -q FETCH_HEAD
  [[ "$OPNGW_REF" == "main" ]] || export OPNGW_RELEASE="$OPNGW_REF"
  # The options were consumed above: the fetched installer gets the original ones.
  OPNGW_FETCHED=1 exec bash "${ROOT_DIR}/install.sh" ${args[@]+"${args[@]}"}
fi

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command '$1' is not installed." >&2
    exit 1
  fi
}

# Docker Engine with Compose v2; on Ubuntu/Debian the installer can set it up.
if ! command -v docker >/dev/null 2>&1; then
  if [[ -r /etc/os-release ]] && grep -qE '^ID(_LIKE)?=.*(debian|ubuntu)' /etc/os-release; then
    if [[ "$INSTALL_DOCKER" == "true" ]] || { [[ "$NON_INTERACTIVE" != "true" ]] && \
        read -r -p "Docker is not installed. Install Docker Engine from docker.com now? [y/N]: " reply && \
        [[ "${reply,,}" == y* ]]; }; then
      require_cmd curl
      curl -fsSL https://get.docker.com | sh
    fi
  fi
fi
require_cmd docker
require_cmd openssl
# The consoles and the node agent are built from their tagged repositories.
require_cmd git
if ! docker compose version >/dev/null 2>&1; then
  echo "Error: Docker Compose v2 ('docker compose') is required." >&2
  exit 1
fi

prompt_value() {
  local var_name="$1"
  local prompt_text="$2"
  local default_val="$3"
  local current="${!var_name}"
  if [[ -n "$current" ]]; then
    return
  fi
  if [[ "$NON_INTERACTIVE" == "true" ]]; then
    if [[ -n "$default_val" ]]; then
      printf -v "$var_name" '%s' "$default_val"
      return
    fi
    echo "Error: ${var_name} is required in --non-interactive mode." >&2
    exit 1
  fi
  local reply=""
  if [[ -n "$default_val" ]]; then
    read -r -p "${prompt_text} [${default_val}]: " reply
    printf -v "$var_name" '%s' "${reply:-$default_val}"
  else
    while [[ -z "$reply" ]]; do
      read -r -p "${prompt_text}: " reply
    done
    printf -v "$var_name" '%s' "$reply"
  fi
}

prompt_bool() {
  local var_name="$1"
  local prompt_text="$2"
  local default_val="${!var_name}"
  if [[ "$NON_INTERACTIVE" == "true" ]]; then
    return
  fi
  local hint="Y/n"
  [[ "$default_val" == "false" ]] && hint="y/N"
  local reply=""
  read -r -p "${prompt_text} [${hint}]: " reply
  case "${reply,,}" in
    y|yes) printf -v "$var_name" 'true' ;;
    n|no)  printf -v "$var_name" 'false' ;;
    "")    ;;
    *)     echo "Please answer y or n." >&2; prompt_bool "$var_name" "$prompt_text" ;;
  esac
}

echo "=== opngw Single-Host Installer ==="
prompt_value BASE_DOMAIN "Base domain (e.g. example.com)" ""
prompt_value CONSOLE_DOMAIN "Tenant console domain" "app.${BASE_DOMAIN}"
prompt_value PLATFORM_DOMAIN "Platform console (admin) domain" "admin.${BASE_DOMAIN}"
prompt_value STORAGE_DOMAIN "S3 endpoint of the object storage" "s3.${BASE_DOMAIN}"
prompt_value DATABASE_DOMAIN "Query API of the SQLite databases" "db.${BASE_DOMAIN}"
prompt_value REGISTRY_DOMAIN "Image registry of the organizations" "registry.${BASE_DOMAIN}"
prompt_value SYNC_HOST "Public or NetBird hostname/IP for external nodes (Sync API :8444)" "control.${BASE_DOMAIN}"
prompt_value REGION "Gateway region name" "eu"

prompt_bool CONSOLE_LETSENCRYPT "Serve the tenant console (${CONSOLE_DOMAIN}) through the gateway with Let's Encrypt? (Answer 'n' for NetBird)"
prompt_bool PLATFORM_LETSENCRYPT "Serve the platform console (${PLATFORM_DOMAIN}) through the gateway with Let's Encrypt? (Answer 'n' for NetBird)"

if [[ "$CONSOLE_LETSENCRYPT" == "false" && "$NON_INTERACTIVE" != "true" ]]; then
  read -r -p "Host bind address for tenant console [${CONSOLE_BIND}]: " reply
  CONSOLE_BIND="${reply:-$CONSOLE_BIND}"
fi
if [[ "$PLATFORM_LETSENCRYPT" == "false" && "$NON_INTERACTIVE" != "true" ]]; then
  read -r -p "Host bind address for platform console [${PLATFORM_BIND}]: " reply
  PLATFORM_BIND="${reply:-$PLATFORM_BIND}"
fi

if [[ "$LETSENCRYPT" == "true" ]]; then
  prompt_value ACME_EMAIL "Contact email for Let's Encrypt (used for gateway routes and enabled consoles)" "ops@${BASE_DOMAIN}"
fi

# Load existing secrets from .env if present so re-runs are idempotent.
EXISTING_SETUP_KEY=""
EXISTING_EXT_GW_KEY=""
EXISTING_EXT_EDGE_KEY=""
EXISTING_RUNNER_KEY=""
EXISTING_STORAGE_KEY=""
EXISTING_DATABASE_KEY=""
EXISTING_REGISTRY_PASSWORD=""
EXISTING_BUILDKIT_APPARMOR=""
if [[ -f "$ENV_FILE" ]]; then
  EXISTING_BUILDKIT_APPARMOR="$(grep -E '^BUILDKIT_APPARMOR=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_RUNNER_KEY="$(grep -E '^OPNGW_RUNNER_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_STORAGE_KEY="$(grep -E '^OPNGW_STORAGE_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_DATABASE_KEY="$(grep -E '^OPNGW_DATABASE_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_REGISTRY_PASSWORD="$(grep -E '^OPNGW_REGISTRY_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_SETUP_KEY="$(grep -E '^OPNGW_SETUP_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_EXT_GW_KEY="$(grep -E '^OPNGW_EXTERNAL_GATEWAY_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
  EXISTING_EXT_EDGE_KEY="$(grep -E '^OPNGW_EXTERNAL_EDGE_KEY=' "$ENV_FILE" | cut -d= -f2- || true)"
fi

OPNGW_SETUP_KEY="${EXISTING_SETUP_KEY:-$(openssl rand -hex 32)}"
OPNGW_EXTERNAL_GATEWAY_KEY="${EXISTING_EXT_GW_KEY:-$(openssl rand -hex 32)}"
OPNGW_EXTERNAL_EDGE_KEY="${EXISTING_EXT_EDGE_KEY:-$(openssl rand -hex 32)}"
OPNGW_RUNNER_KEY="${EXISTING_RUNNER_KEY:-$(openssl rand -hex 32)}"
OPNGW_STORAGE_KEY="${EXISTING_STORAGE_KEY:-$(openssl rand -hex 32)}"
OPNGW_DATABASE_KEY="${EXISTING_DATABASE_KEY:-$(openssl rand -hex 32)}"
# Password of the bundled PostgreSQL (--postgres); kept across runs like the keys.
OPNGW_POSTGRES_PASSWORD="$(grep -E '^OPNGW_POSTGRES_PASSWORD=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
if [[ "$CONTROL_POSTGRES" == "true" && -z "$OPNGW_POSTGRES_PASSWORD" ]]; then
  OPNGW_POSTGRES_PASSWORD="$(openssl rand -hex 24)"
fi
OPNGW_REGISTRY_PASSWORD="${EXISTING_REGISTRY_PASSWORD:-$(openssl rand -hex 24)}"
DOCKER_GID="$(stat -c %g /var/run/docker.sock 2>/dev/null || stat -f %g /var/run/docker.sock)"

CONSOLE_ORIGIN="https://${CONSOLE_DOMAIN}"
PLATFORM_ORIGIN="https://${PLATFORM_DOMAIN}"
# `[hosting.stream] host` (ADR-0131, --stream-host): the tenant console's Stream pages allow it
# in their Content Security Policy. Kept from .env across runs.
STREAM_HOST="${STREAM_HOST:-$(stored_setting "$ENV_FILE" STREAM_HOST)}"

# The gateway owns 80/443; consoles with Let's Encrypt are platform routes of the gateway.
GATEWAY_HTTP_BIND="0.0.0.0:80"
GATEWAY_HTTPS_BIND="0.0.0.0:443"
PLATFORM_ROUTES=""
if [[ "$CONSOLE_LETSENCRYPT" == "true" ]]; then
  PLATFORM_ROUTES+=$'\n[[platform_route]]\n'"host = \"${CONSOLE_DOMAIN}\""$'\nupstream = ["control:3000"]\n'
fi
if [[ "$PLATFORM_LETSENCRYPT" == "true" ]]; then
  PLATFORM_ROUTES+=$'\n[[platform_route]]\n'"host = \"${PLATFORM_DOMAIN}\""$'\nupstream = ["control:3001"]\n'
fi
# The public S3 endpoint (--public-storage): Iceberg clients of a bucket's catalog get it with
# their table's storage settings, applications declaring buckets theirs. Without it the catalog
# vends no endpoint (the internal one is not reachable from outside).
STORAGE_ENDPOINT_LINE=""
if [[ "$PUBLIC_STORAGE" == "true" ]]; then
  STORAGE_ENDPOINT_LINE="# Published object storage (--public-storage).
storage_endpoint = \"https://${STORAGE_DOMAIN}\"
"
fi
# Object storage, only with --public-storage: uploads up to 5 GiB per request plus the framing of
# signed chunks (ADR-0062). Applications reach it through their bindings (ADR-0083).
if [[ "$PUBLIC_STORAGE" == "true" ]]; then
  PLATFORM_ROUTES+=$'\n[[platform_route]]\n'"host = \"${STORAGE_DOMAIN}\""$'\nupstream = ["storage:9000"]\nmax_body_bytes = 5905580032\ntimeout_ms = 300000\n'
fi
# SQLite query API, only with --public-database: requests up to 4 MiB, 30 s per request on the
# node (ADR-0066).
if [[ "$PUBLIC_DATABASE" == "true" ]]; then
  PLATFORM_ROUTES+=$'\n[[platform_route]]\n'"host = \"${DATABASE_DOMAIN}\""$'\nupstream = ["database:9100"]\ntimeout_ms = 60000\n'
fi
# Organizations' registry: image layers up to 10 GiB per request, 5 minutes to the answer (ADR-0077).
PLATFORM_ROUTES+=$'\n[[platform_route]]\n'"host = \"${REGISTRY_DOMAIN}\""$'\nupstream = ["control:5080"]\nmax_body_bytes = 10737418240\ntimeout_ms = 300000\n'

# The ACME client's directory and the root it trusts for it (ca_bundle inside control).
ACME_CA_BUNDLE_PATH=""
ACME_DIRECTORY_SECTION=""
if [[ "$INTERNAL_ACME" == "true" ]]; then
  # The control plane serves the directory on :8446 with a certificate from its infrastructure CA
  # for "control" and the sync host; its own client reaches it inside the installation and trusts
  # the installation's root, which the sync API writes to /shared/sync-ca.pem.
  ACME_DIRECTORY="https://control:8446/acme/platform/directory"
  ACME_CA_BUNDLE_PATH="/shared/sync-ca.pem"
  domains_toml=""
  IFS=',' read -r -a acme_domains <<<"${INTERNAL_ACME_DOMAINS:-$BASE_DOMAIN}"
  for domain in "${acme_domains[@]}"; do
    domain="${domain// /}"
    [[ -n "$domain" ]] && domains_toml+="\"${domain}\", "
  done
  ACME_DIRECTORY_SECTION=$'\n# Own ACME directory (ADR-0114): certificates from the installation\'s PKI after HTTP-01/DNS-01\n# validation; https://<names>:8446/acme/platform/directory, clients trust the root CA.\n[acme_directory]\naddress = "0.0.0.0:8446"\n'
  ACME_DIRECTORY_SECTION+="names = [\"control\", \"${SYNC_HOST}\"]"$'\n'
  ACME_DIRECTORY_SECTION+="domains = [${domains_toml%, }]"$'\n'
  if [[ -n "$INTERNAL_ACME_RESOLVER" ]]; then
    ACME_DIRECTORY_SECTION+="resolver = \"${INTERNAL_ACME_RESOLVER}\""$'\n'
  fi
elif [[ -n "$ACME_DIRECTORY_URL" ]]; then
  ACME_DIRECTORY="$ACME_DIRECTORY_URL"
elif [[ "$ACME_STAGING" == "true" ]]; then
  ACME_DIRECTORY="https://acme-staging-v02.api.letsencrypt.org/directory"
else
  ACME_DIRECTORY="https://acme-v02.api.letsencrypt.org/directory"
fi
ACME_CONTACT="[]"
[[ -n "$ACME_EMAIL" ]] && ACME_CONTACT="[\"mailto:${ACME_EMAIL}\"]"

mkdir -p "$CONFIG_DIR"
# Registry logins of the user running the installer (a private registry given with --registry):
# the updater container pulls the next release with them (DOCKER_CONFIG in its environment). A
# configuration that keeps its secrets in a credential helper cannot be used there.
DOCKER_AUTH_DIR="${ROOT_DIR}/.opngw/docker"
mkdir -p "$DOCKER_AUTH_DIR"
chmod 700 "$DOCKER_AUTH_DIR"
DOCKER_USER_CONFIG="${DOCKER_CONFIG:-${HOME:-/root}/.docker}/config.json"
if [[ -z "$OPNGW_UPDATER" && -f "$DOCKER_USER_CONFIG" ]]; then
  if grep -q '"credsStore"\|"credHelpers"' "$DOCKER_USER_CONFIG"; then
    echo "Note: your Docker registry logins live in a credential helper; the updater cannot use them." >&2
  else
    install -m 600 "$DOCKER_USER_CONFIG" "${DOCKER_AUTH_DIR}/config.json"
  fi
fi
# Root of a private ACME directory's TLS certificate, mounted at /etc/opngw/acme-ca.pem (kept
# from an earlier run unless --acme-ca-bundle is given again; empty when unused).
if [[ -n "$ACME_CA_BUNDLE" ]]; then
  install -m 0644 "$ACME_CA_BUNDLE" "${CONFIG_DIR}/acme-ca.pem"
elif [[ ! -f "${CONFIG_DIR}/acme-ca.pem" ]]; then
  install -m 0644 /dev/null "${CONFIG_DIR}/acme-ca.pem"
fi
if [[ "$INTERNAL_ACME" != "true" && -n "$ACME_DIRECTORY_URL" && -s "${CONFIG_DIR}/acme-ca.pem" ]]; then
  ACME_CA_BUNDLE_PATH="/etc/opngw/acme-ca.pem"
fi
ACME_CA_BUNDLE_LINE=""
[[ -n "$ACME_CA_BUNDLE_PATH" ]] && ACME_CA_BUNDLE_LINE="ca_bundle = \"${ACME_CA_BUNDLE_PATH}\""

# The releases the platform console offers (default: GitHub's releases API).
# Mail (ADR-0157): [email] in control.toml and [smtp] in gateway.toml.
EMAIL_SECTION=""
SMTP_SECTION=""
if [[ -n "$MAIL_HOSTNAME" ]]; then
  [[ "$MAIL_HOSTNAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z0-9-]+$ ]] \
    || { echo "--mail-hostname must be a lower-case host name such as mx1.example.com" >&2; exit 1; }
  [[ -z "$SMTP_BIND" || "$SMTP_BIND" == "127.0.0.1:2525" ]] && SMTP_BIND="0.0.0.0:25"
  SMTP_SECTION="
# Inbound mail for the tenants' routing domains (ADR-0111, ADR-0157): ESMTP with STARTTLS, SPF,
# DKIM and DMARC checks and limits; the control plane routes every message. Docker publishes
# \${SMTP_BIND} (default host port 25) to 2525.
[smtp]
address = \"0.0.0.0:2525\"
hostname = \"${MAIL_HOSTNAME}\"
# dnsbl = [\"zen.dnsbl.example\"]   # DNS blocklists (ADR-0157 §3); most need a registration"
fi
SMTP_BIND="${SMTP_BIND:-127.0.0.1:2525}"
if [[ -n "$MAIL_HOSTNAME" || -n "$EMAIL_RELAY" ]]; then
  if [[ -z "$EMAIL_SPF" ]]; then
    EMAIL_SPF="a:${MAIL_HOSTNAME:-${SYNC_HOST:-${BASE_DOMAIN}}}"
    [[ "${MAIL_HOSTNAME:-${SYNC_HOST:-}}" =~ ^[0-9.]+$ ]] && EMAIL_SPF="ip4:${MAIL_HOSTNAME:-$SYNC_HOST}"
  fi
  EMAIL_SECTION="
# Email for applications (ADR-0108, ADR-0123, ADR-0157): sending domains, DKIM, the send API and
# bindings; inbound routing when [email.routing] is present.
[email]
spf = \"${EMAIL_SPF}\""
  if [[ -n "$EMAIL_RELAY" ]]; then
    [[ "$EMAIL_RELAY" =~ ^[A-Za-z0-9.-]+:[0-9]+$ ]] \
      || { echo "--email-relay is host:port, e.g. smtp.relay.example:587" >&2; exit 1; }
    [[ "$EMAIL_RELAY_TLS" =~ ^(starttls|tls|none)$ ]] \
      || { echo "--email-relay-tls is starttls, tls or none" >&2; exit 1; }
    EMAIL_SECTION+="
[email.delivery]
mode = \"relay\"
[email.relay]
host = \"${EMAIL_RELAY%:*}\"
port = ${EMAIL_RELAY##*:}
security = \"${EMAIL_RELAY_TLS}\"
# username = \"opngw\"
# password_file = \"/etc/opngw/relay-password\""
  else
    EMAIL_SECTION+="
# Direct delivery (ADR-0123, the default): set helo = \"mta.example.com\" above and the egress
# addresses below; each needs reverse DNS (PTR = helo) and outbound port 25 must be open.
# [email.delivery]
# source_addresses = [\"198.51.100.7\"]"
  fi
  if [[ -n "$MAIL_HOSTNAME" ]]; then
    EMAIL_SECTION+="
[email.routing]
mx = [\"${MAIL_HOSTNAME}\"]"
  fi
fi
UPDATES_RELEASES_LINE=""
[[ -z "$OPNGW_RELEASES_API" ]] || UPDATES_RELEASES_LINE="releases_url = \"${OPNGW_RELEASES_API}\""

# Compose files: privileged BuildKit replaces the rootless one; a docker-compose.override.yml next
# to the compose file stays in effect (COMPOSE_FILE turns off compose's own lookup of it).
COMPOSE_FILE_LINE=""
compose_files=()
if [[ "$BUILDKIT_MODE" == "privileged" ]]; then
  compose_files+=(deploy/compose/buildkit-privileged.yml)
fi
# Control plane database and instances (ADR-0150/0151): generated .opngw/compose.control.yml.
CONTROL_COMPOSE="${ROOT_DIR}/.opngw/compose.control.yml"
CONTROL_DB_URL="sqlite:///var/lib/opngw/control.db"
if [[ -n "$CONTROL_DATABASE_URL" ]]; then
  CONTROL_DB_URL="$CONTROL_DATABASE_URL"
elif [[ "$CONTROL_POSTGRES" == "true" ]]; then
  # The password comes from OPNGW_DATABASE_PASSWORD (.env), not from the URL.
  CONTROL_DB_URL="postgres://opngw@postgres:5432/opngw"
fi
if [[ -n "$CONTROL_DATABASE_URL" || "$CONTROL_POSTGRES" == "true" ]]; then
  mkdir -p "${ROOT_DIR}/.opngw"
  {
    echo "# Generated by install.sh (--database-url/--postgres/--control-replicas); do not edit."
    echo "x-control-health: &control-health"
    echo "  test: [\"CMD\", \"/usr/local/bin/opngw-control\", \"--config\", \"/etc/opngw/control.toml\", \"ready\"]"
    echo "  interval: 5s"
    echo "  timeout: 3s"
    echo "  retries: 60"
    echo "services:"
    echo "  control:"
    echo "    environment:"
    echo "      OPNGW_DATABASE_PASSWORD: \${OPNGW_POSTGRES_PASSWORD:-}"
    echo "      OPNGW_INSTANCE_NAME: control-1"
    echo "    healthcheck: *control-health"
    if [[ "$CONTROL_POSTGRES" == "true" ]]; then
      echo "    depends_on:"
      echo "      postgres: { condition: service_healthy }"
      echo "  postgres:"
      echo "    image: postgres:17"
      echo "    restart: unless-stopped"
      echo "    networks: [opngw]"
      echo "    environment:"
      echo "      POSTGRES_USER: opngw"
      echo "      POSTGRES_DB: opngw"
      echo "      POSTGRES_PASSWORD: \${OPNGW_POSTGRES_PASSWORD:?run ./install.sh --postgres}"
      echo "    volumes:"
      echo "      - control-postgres:/var/lib/postgresql/data"
      echo "    healthcheck:"
      echo "      test: [\"CMD\", \"pg_isready\", \"-U\", \"opngw\", \"-d\", \"opngw\"]"
      echo "      interval: 5s"
      echo "      timeout: 3s"
      echo "      retries: 30"
    fi
    for ((n = 2; n <= CONTROL_REPLICAS; n++)); do
      # Same image, configuration and key volume; no host ports (control-1 publishes them); the
      # alias `control` lets gateways, nodes and the bindings proxy reach any instance.
      echo "  control-${n}:"
      echo "    extends: { file: docker-compose.yml, service: control }"
      echo "    ports: !reset []"
      echo "    environment:"
      echo "      OPNGW_DATABASE_PASSWORD: \${OPNGW_POSTGRES_PASSWORD:-}"
      echo "      OPNGW_INSTANCE_NAME: control-${n}"
      echo "    healthcheck: *control-health"
      echo "    networks:"
      echo "      opngw:"
      echo "        aliases: [control]"
      echo "    depends_on:"
      echo "      control: { condition: service_healthy }"
    done
    if [[ "$CONTROL_POSTGRES" == "true" ]]; then
      echo "volumes:"
      echo "  control-postgres:"
    fi
  } >"$CONTROL_COMPOSE"
  compose_files+=(.opngw/compose.control.yml)
else
  rm -f "$CONTROL_COMPOSE"
fi
if (( ${#compose_files[@]} > 0 )); then
  COMPOSE_FILE_LINE="COMPOSE_FILE=docker-compose.yml"
  for file in "${compose_files[@]}"; do COMPOSE_FILE_LINE+=":${file}"; done
  if [[ -f "${ROOT_DIR}/docker-compose.override.yml" ]]; then
    COMPOSE_FILE_LINE+=":docker-compose.override.yml"
  fi
fi

# 1. Write .env (mode 0600)
umask 077
cat >"$ENV_FILE" <<EOF
# Generated by install.sh — keep secret keys private. Its settings are the defaults of the next
# run (./install.sh --update).
OPNGW_REGISTRY=${OPNGW_REGISTRY}
OPNGW_TAG=${OPNGW_TAG}
# The release installed and its commit (a later run of the same checkout keeps its images).
OPNGW_RELEASE=${OPNGW_TAG}
OPNGW_RELEASE_COMMIT=${HEAD_COMMIT}
BUILD_IMAGES=${BUILD_IMAGES}
RELEASE_CHANNEL=${RELEASE_CHANNEL}
AUTO_UPDATES=${AUTO_UPDATES}
AUTO_UPDATE_INTERVAL=${AUTO_UPDATE_INTERVAL}
OPNGW_RELEASES_API=${OPNGW_RELEASES_API}
OPNGW_REPO_URL=${OPNGW_REPO_URL}
BUILDKIT_MODE=${BUILDKIT_MODE}
# gVisor (ADR-0169): installed into the Docker Engine with --sandbox gvisor; the runner reports it.
SANDBOX=${SANDBOX}
SANDBOX_POLICY=${SANDBOX_POLICY}
OPNGW_SANDBOX_VERSION=$( [[ "$SANDBOX" == "gvisor" ]] && echo "release-${GVISOR_RELEASE}" )
${COMPOSE_FILE_LINE}
# The updater container mounts the installation at this path (ADR-0079).
OPNGW_INSTALL_DIR=${ROOT_DIR}

BASE_DOMAIN=${BASE_DOMAIN}
ACME_EMAIL=${ACME_EMAIL}
ACME_STAGING=${ACME_STAGING}
ACME_DIRECTORY_URL=${ACME_DIRECTORY_URL}
INTERNAL_ACME=${INTERNAL_ACME}
INTERNAL_ACME_DOMAINS=${INTERNAL_ACME_DOMAINS}
INTERNAL_ACME_RESOLVER=${INTERNAL_ACME_RESOLVER}
INTERNAL_ACME_BIND=${INTERNAL_ACME_BIND}
TRUSTED_DOMAINS=${TRUSTED_DOMAINS}
CONTROL_DATABASE_URL=${CONTROL_DATABASE_URL}
CONTROL_POSTGRES=${CONTROL_POSTGRES}
CONTROL_REPLICAS=${CONTROL_REPLICAS}
TECHNITIUM_URLS=${TECHNITIUM_URLS}
DNS_UPSTREAMS=${DNS_UPSTREAMS}
INTERNAL_DNS=${INTERNAL_DNS}
REGION=${REGION}
SYNC_HOST=${SYNC_HOST}

CONSOLE_DOMAIN=${CONSOLE_DOMAIN}
PLATFORM_DOMAIN=${PLATFORM_DOMAIN}
STORAGE_DOMAIN=${STORAGE_DOMAIN}
DATABASE_DOMAIN=${DATABASE_DOMAIN}
REGISTRY_DOMAIN=${REGISTRY_DOMAIN}
PUBLIC_BUCKET_DOMAIN=${PUBLIC_BUCKET_DOMAIN}
CONSOLE_ORIGIN=${CONSOLE_ORIGIN}
PLATFORM_ORIGIN=${PLATFORM_ORIGIN}
STREAM_HOST=${STREAM_HOST}
APPLE_APP_IDS=${APPLE_APP_IDS}
PUSH_PROVIDER=${PUSH_PROVIDER}
APNS_KEY_FILE=${APNS_KEY_FILE}
APNS_KEY_ID=${APNS_KEY_ID}
APNS_TEAM_ID=${APNS_TEAM_ID}
APNS_TOPICS=${APNS_TOPICS}
PUSH_RELAY_URL=${PUSH_RELAY_URL}
MFA_REQUIRED_FOR_ADMINS=${MFA_REQUIRED_FOR_ADMINS}
ORG_SELF_SERVICE=${ORG_SELF_SERVICE}
ORG_MAX_PER_USER=${ORG_MAX_PER_USER}
CONSOLE_LETSENCRYPT=${CONSOLE_LETSENCRYPT}
PLATFORM_LETSENCRYPT=${PLATFORM_LETSENCRYPT}

CONSOLE_BIND=${CONSOLE_BIND}
PLATFORM_BIND=${PLATFORM_BIND}
SYNC_BIND=${SYNC_BIND}
EDGE_LISTENER_BIND=${EDGE_LISTENER_BIND}
SMTP_BIND=${SMTP_BIND}
MAIL_HOSTNAME=${MAIL_HOSTNAME}
EMAIL_RELAY=${EMAIL_RELAY}
EMAIL_RELAY_TLS=${EMAIL_RELAY_TLS}
EMAIL_SPF=${EMAIL_SPF}
GATEWAY_HTTP_BIND=${GATEWAY_HTTP_BIND}
GATEWAY_HTTPS_BIND=${GATEWAY_HTTPS_BIND}
GATEWAY_ADMIN_BIND=127.0.0.1:9090

OPNGW_SETUP_KEY=${OPNGW_SETUP_KEY}
OPNGW_EXTERNAL_GATEWAY_KEY=${OPNGW_EXTERNAL_GATEWAY_KEY}
OPNGW_EXTERNAL_EDGE_KEY=${OPNGW_EXTERNAL_EDGE_KEY}
OPNGW_RUNNER_KEY=${OPNGW_RUNNER_KEY}
OPNGW_STORAGE_KEY=${OPNGW_STORAGE_KEY}
OPNGW_DATABASE_KEY=${OPNGW_DATABASE_KEY}
OPNGW_POSTGRES_PASSWORD=${OPNGW_POSTGRES_PASSWORD}
OPNGW_REGISTRY_PASSWORD=${OPNGW_REGISTRY_PASSWORD}

# Hosting (runner, internal registry, BuildKit)
OPNGW_SUBNET=${OPNGW_SUBNET}
OPNGW_BRIDGE_ADDRESS=${OPNGW_BRIDGE_ADDRESS}
OPNGW_TENANT_SUBNETS=${OPNGW_TENANT_SUBNETS}
OPNGW_ALLOW_REGISTRIES=${OPNGW_ALLOW_REGISTRIES}
DOCKER_GID=${DOCKER_GID}
# Isolate hosts of the runner (ADR-0086); empty: the runner hosts no isolates.
OPNGW_WORKERD_IMAGE=${OPNGW_WORKERD_IMAGE}
EOF
chmod 600 "$ENV_FILE"

# PostgreSQL images for `kind: postgres` resources, pinned by the digest pulled now (ADR-0068):
# opngw's image of this release (postgres:<major>-alpine plus pgvector and PostGIS, ADR-0126 §1),
# or the official image when it cannot be pulled. Entries an operator set stay; entries of the
# official image are replaced by opngw's, which running instances reach only through an upgrade
# (ADR-0106), since each instance keeps the image it is pinned to.
POSTGRES_IMAGES="$(sed -n 's/^postgres_images = { \(.*\) }$/\1/p' "${CONFIG_DIR}/control.toml" 2>/dev/null || true)"
pinned_postgres() { # version → "<repository>@<digest>" of the image pulled, empty when none
  local version=$1 ref
  for ref in "${OPNGW_REGISTRY}/postgres:${version}-${OPNGW_TAG}" "docker.io/library/postgres:${version}-alpine"; do
    if docker pull -q "$ref" >/dev/null 2>&1; then
      digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$ref")"
      echo "${ref}@${digest#*@}"
      return
    fi
  done
}
kept=""
for version in 16 17 18; do
  entry="$(printf '%s' "$POSTGRES_IMAGES" | grep -o "\"${version}\" = \"[^\"]*\"" || true)"
  if [[ -n "$entry" && "$entry" != *"docker.io/library/postgres:"* ]]; then
    kept+="${entry}, "
    continue
  fi
  image="$(pinned_postgres "$version")"
  if [[ -z "$image" ]]; then
    [[ -n "$entry" ]] && kept+="${entry}, "
    echo "Warning: cannot pull a PostgreSQL ${version} image; it will not be offered." >&2
    continue
  fi
  if [[ "$image" == docker.io/library/* ]]; then
    echo "Warning: ${OPNGW_REGISTRY}/postgres:${version}-${OPNGW_TAG} cannot be pulled; PostgreSQL ${version} uses the official image (no vector, no postgis)." >&2
    [[ -n "$entry" ]] && { kept+="${entry}, "; continue; }
  fi
  kept+="\"${version}\" = \"${image}\", "
done
POSTGRES_IMAGES="${kept%, }"

# 2. Write control.toml
# Installation trust for domains (ADR-0115 §5) only with --trusted-domains.
TRUSTED_DOMAINS_SECTION=""
if [[ -n "$TRUSTED_DOMAINS" ]]; then
  trusted_toml=""
  IFS=',' read -r -a trusted_list <<<"$TRUSTED_DOMAINS"
  for domain in "${trusted_list[@]}"; do
    domain="${domain// /}"
    [[ -n "$domain" ]] && trusted_toml+="\"${domain}\", "
  done
  TRUSTED_DOMAINS_SECTION=$'\n# Domains verified without a TXT record (ADR-0115 §5; --trusted-domains).\n[domains]\n'
  TRUSTED_DOMAINS_SECTION+="trusted_suffixes = [${trusted_toml%, }]"$'\n'
fi
# Managed public URLs of buckets only with --public-bucket-domain (ADR-0127).
PUBLIC_BUCKET_LINE=""
if [[ -n "$PUBLIC_BUCKET_DOMAIN" ]]; then
  PUBLIC_BUCKET_LINE="domain = \"${PUBLIC_BUCKET_DOMAIN}\""
fi
# Stream (ADR-0131 and its addendum of 2026-12-06) only with --stream-host: the gateways reach the
# Stream host on the control plane's own listener (the management API stays on loopback), the
# transcoders reach the job API through the gateways and trust a private ACME root.
STREAM_SECTION=""
if [[ -n "$STREAM_HOST" ]]; then
  STREAM_SECTION=$'\n# Stream (ADR-0131; --stream-host): playback, upload URLs and the transcoders\' job API.\n[hosting.stream]\n'
  STREAM_SECTION+="host = \"${STREAM_HOST}\""$'\nlisten = "0.0.0.0:8448"\nupstream = ["control:8448"]\n'
  STREAM_SECTION+="transcoder_image = \"${OPNGW_REGISTRY}/opngw-transcoder:${OPNGW_TAG}\""$'\n'
  [[ -z "$ACME_CA_BUNDLE_PATH" ]] || STREAM_SECTION+="job_ca = \"${ACME_CA_BUNDLE_PATH}\""$'\n'
fi
# Push to the mobile apps (ADR-0163 §3): content-free alerts; the key file is only named here.
PUSH_SECTION="[push]
provider = \"${PUSH_PROVIDER}\""
if [[ "$PUSH_PROVIDER" == "apns" ]]; then
  APNS_TOPICS_TOML="$(printf '"%s", ' ${APNS_TOPICS//,/ })"
  PUSH_SECTION+="

[push.apns]
key_file = \"${APNS_KEY_FILE}\"
key_id = \"${APNS_KEY_ID}\"
team_id = \"${APNS_TEAM_ID}\"
topics = [${APNS_TOPICS_TOML%, }]"
fi
PUSH_SECTION+="

[push.relay]
url = \"${PUSH_RELAY_URL}\""

cat >"${CONFIG_DIR}/control.toml" <<EOF
# Generated by install.sh
public_origin = "${CONSOLE_ORIGIN}"
rp_id = "${BASE_DOMAIN}"
signing_key = "/var/lib/opngw/sync-signing.pk8"

[listener]
address = "127.0.0.1:8080"

[platform]
address = "127.0.0.1:8081"
public_origin = "${PLATFORM_ORIGIN}"

[database]
url = "${CONTROL_DB_URL}"

[pki]
master_key = "/var/lib/opngw/pki-master.key"
auto_setup = true

[acme]
directory = "${ACME_DIRECTORY}"
contact = ${ACME_CONTACT}
accept_terms = true
${ACME_CA_BUNDLE_LINE}
${ACME_DIRECTORY_SECTION}
${TRUSTED_DOMAINS_SECTION}
${TECHNITIUM_SECTION}

[sync]
address = "0.0.0.0:8444"
names = ["control", "${SYNC_HOST}"]
ca_out = "/shared/sync-ca.pem"

[login]
address = "127.0.0.1:8082"
upstream = ["control:3002"]

# Builds of hosted applications: BuildKit pushes to the internal registry, the runner pulls from
# it through the host's Docker Engine (ADR-0057, ADR-0058).
[hosting]
build_registry = "registry:5000"
pull_registry = "localhost:5000"
# Database nodes ship every commit to the local object storage (ADR-0067).
backup_endpoint = "http://storage:9000"
# When components run under gVisor (ADR-0169; --sandbox-policy): available, required, preferred.
sandbox = "${SANDBOX_POLICY}"
${STORAGE_ENDPOINT_LINE}# Bytes each tenant may keep in buckets (objects and unfinished uploads), e.g. 100 GiB:
# storage_quota_bytes = 107374182400
postgres_images = { ${POSTGRES_IMAGES} }

# Bindings (ADR-0083): applications reach buckets, SQLite and standalone PostgreSQL only through
# the bindings proxy in their network, which goes over mutual TLS to the gateway's bindings
# listener; nothing of it is published on the host.
[hosting.bindings]
address = "gateway:7443"
storage = "storage:9000"
database = "database:9100"
# Workflow bindings (ADR-0091): the gateways pass them to the control plane's bindings API, which
# listens only inside the installation.
control = "control:8447"
control_listen = "0.0.0.0:8447"

# Internal DNS (ADR-0118): the runner's resolver answers <component>.<environment>.<app>.internal
# and smtp.opngw for every workload of the runner and forwards every other name, by default to
# Cloudflare (--dns-upstreams, --no-internal-dns).
[hosting.internal_dns]
enabled = ${INTERNAL_DNS}
${DNS_UPSTREAMS_LINE}
# Where applications reach the control plane's own services (smtp.opngw), if they can:
# service_addresses = ["10.0.0.2"]

# Public buckets (ADR-0127): a bucket's managed URL and custom domains serve GET and HEAD of its
# objects through the gateways, which sign them for the storage node; never listings or writes.
[hosting.public_buckets]
upstream = ["storage:9000"]
${PUBLIC_BUCKET_LINE}
${STREAM_SECTION}

# Image registries of the organizations (ADR-0077): docker push/pull ${REGISTRY_DOMAIN}/<org>/…,
# signed in with a management token or \`opngw registry login\`; forwarded to the internal registry.
[registry]
address = "0.0.0.0:5080"
public_host = "${REGISTRY_DOMAIN}"
upstream = "https://registry:5000"
upstream_ca = "/etc/opngw/registry-ca.crt"
upstream_password_env = "OPNGW_REGISTRY_PASSWORD"

${PUSH_SECTION}

# Sign-in approval in the opngw app (ADR-0163 §5; --mfa-required-for-admins, kept on --update).
[mfa]
required_for_admins = ${MFA_REQUIRED_FOR_ADMINS}

# Organizations people create themselves (ADR-0165; --org-self-service and --org-max-per-user,
# kept on --update). Platform admins always create them in the platform console.
[organizations]
self_service = ${ORG_SELF_SERVICE}
${ORG_MAX_PER_USER:+max_per_user = ${ORG_MAX_PER_USER}}

# The public realtime API (ADR-0155 addendum): https://${CONSOLE_DOMAIN}/realtime/v1 (TURN
# credentials, the SFU API, meeting joins over WebSocket) goes from the gateway to this listener,
# which serves nothing else. [realtime.turn] names the edges with [turn] once there are any.
[realtime]
listen = "0.0.0.0:8090"
hosts = ["${CONSOLE_DOMAIN}"]
upstream = ["control:8090"]

${EMAIL_SECTION}

# Updates from the platform console (ADR-0079): requests go to the updater container through the
# volume \`updates\`, which only the two share.
[updates]
dir = "/var/lib/opngw/updates"
${UPDATES_RELEASES_LINE}
# Defaults until chosen in the platform console (ADR-0079 addendum).
channel = "${RELEASE_CHANNEL}"
auto = $([[ "$AUTO_UPDATES" == on ]] && echo true || echo false)
auto_interval_secs = ${AUTO_UPDATE_INTERVAL}
${PLATFORM_ROUTES}
# Local single-host gateway joins automatically.
[[setup_key]]
name = "local-gateway"
role = "gateway"
region = "${REGION}"
secret_env = "OPNGW_SETUP_KEY"

# Local runner for hosted applications joins automatically.
[[setup_key]]
name = "local-runner"
role = "runner"
secret_env = "OPNGW_RUNNER_KEY"

# Local storage node for object storage joins automatically.
[[setup_key]]
name = "local-storage"
role = "storage"
secret_env = "OPNGW_STORAGE_KEY"

# Local database node for SQLite databases joins automatically.
[[setup_key]]
name = "local-database"
role = "database"
secret_env = "OPNGW_DATABASE_KEY"

# Reusable setup keys for expanding this installation with external nodes later.

[[setup_key]]
name = "external-gateways"
role = "gateway"
region = "${REGION}"
secret_env = "OPNGW_EXTERNAL_GATEWAY_KEY"
requires_approval = true

[[setup_key]]
name = "external-edges"
role = "edge"
region = "${REGION}"
secret_env = "OPNGW_EXTERNAL_EDGE_KEY"
requires_approval = true
EOF

# 3. Write gateway.toml
cat >"${CONFIG_DIR}/gateway.toml" <<EOF
# Generated by install.sh
[listener]
address = "0.0.0.0:8443"
http_address = "0.0.0.0:8080"
edge_address = "0.0.0.0:8445"
edge_advertise = "${SYNC_HOST}:8445"
# Bindings of the applications (ADR-0083): mutual TLS, inside the \`opngw\` network only.
bindings_address = "0.0.0.0:7443"

[admin]
address = "0.0.0.0:9090"

[sync]
endpoint = "https://control:8444"
ca = "/shared/sync-ca.pem"
node_name = "gateway-${REGION}-1"
state_dir = "/var/lib/opngw"
${SMTP_SECTION}
EOF

# 4. Local PKI for the internal registry, BuildKit and the runner (created once, kept on re-runs).
#    Nothing here is reachable from outside the host.
LOCAL_PKI="${ROOT_DIR}/.opngw/pki-local"
REGISTRY_DIR="${ROOT_DIR}/.opngw/registry"
BUILDKIT_DIR="${ROOT_DIR}/.opngw/buildkit"
RUNNER_DIR="${ROOT_DIR}/.opngw/runner"
mkdir -p "$LOCAL_PKI" "$REGISTRY_DIR" "$BUILDKIT_DIR" "$RUNNER_DIR/buildkit"

as_owner() { # uid file... : make files readable for the container user only
  local uid="$1"; shift
  if [[ $EUID -eq 0 ]]; then chown "$uid:$uid" "$@"; else sudo chown "$uid:$uid" "$@"; fi
}

issue_cert() { # name subject san [extendedKeyUsage]
  local name="$1" subject="$2" san="$3" usage="${4:-serverAuth}"
  [[ -f "$LOCAL_PKI/$name.crt" ]] && return 0
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$LOCAL_PKI/$name.key" -out "$LOCAL_PKI/$name.csr" -subj "/CN=$subject" 2>/dev/null
  openssl x509 -req -in "$LOCAL_PKI/$name.csr" -CA "$LOCAL_PKI/ca.crt" -CAkey "$LOCAL_PKI/ca.key" \
    -CAcreateserial -days 3650 -out "$LOCAL_PKI/$name.crt" \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$san" "$usage") 2>/dev/null
  rm -f "${LOCAL_PKI:?}/${name:?}.csr"
}

if [[ ! -f "$LOCAL_PKI/ca.crt" ]]; then
  openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -keyout "$LOCAL_PKI/ca.key" -out "$LOCAL_PKI/ca.crt" -subj "/CN=opngw local services" 2>/dev/null
fi
issue_cert registry registry "DNS:registry,DNS:localhost,IP:127.0.0.1"
issue_cert buildkit buildkit "DNS:buildkit"
issue_cert runner runner "DNS:runner" clientAuth

# Registry: certificate, key and the runner's login (bcrypt, generated with Apache's tool).
cp "$LOCAL_PKI/registry.crt" "$LOCAL_PKI/registry.key" "$LOCAL_PKI/ca.crt" "$REGISTRY_DIR/"
# The CA certificate is public; control (non-root) reads it to trust the internal registry.
chmod 644 "$REGISTRY_DIR/ca.crt"
# The password goes in on standard input, never as an argument visible in the process list.
printf '%s' "$OPNGW_REGISTRY_PASSWORD" \
  | docker run --rm -i --entrypoint htpasswd httpd:2.4.62-alpine -nBi opngw \
  >"$REGISTRY_DIR/htpasswd"
chmod 600 "$REGISTRY_DIR/registry.key"

# BuildKit (rootless, uid 1000): server certificate, client CA and trust for the registry.
cp "$LOCAL_PKI/ca.crt" "$LOCAL_PKI/buildkit.crt" "$LOCAL_PKI/buildkit.key" "$BUILDKIT_DIR/"
# buildkitd reads its configuration only at start: a changed one restarts it once idle
# (deploy/updater/buildkit-reload.sh, after the stack is up and on every pass of the updater).
BUILDKIT_PREVIOUS="$(cat "$BUILDKIT_DIR/buildkitd.toml" 2>/dev/null || true)"
cat >"$BUILDKIT_DIR/buildkitd.toml" <<EOT
[registry."registry:5000"]
  ca = ["/etc/buildkit/certs/ca.crt"]
EOT
# Build steps resolve through the internal DNS (ADR-0118 addendum 2026-12-06): the runner attaches
# the resolver to the build network at its last host address.
if [[ "$INTERNAL_DNS" == "true" ]]; then
  build_subnet="${OPNGW_BUILD_SUBNET:-10.234.255.0/24}"
  build_base="${build_subnet%/*}"
  printf '\n[dns]\n  nameservers = ["%s.254"]\n' "${build_base%.*}" >>"$BUILDKIT_DIR/buildkitd.toml"
fi
if [[ -n "$BUILDKIT_PREVIOUS" && "$BUILDKIT_PREVIOUS" != "$(cat "$BUILDKIT_DIR/buildkitd.toml")" ]]; then
  touch "$BUILDKIT_DIR/.restart-pending"
fi
chmod 600 "$BUILDKIT_DIR/buildkit.key"
# The directories as well: they are created under umask 077 (root only), and the containers run
# as these users, so they could not even open them.
as_owner 1000 "$BUILDKIT_DIR" "$BUILDKIT_DIR"/*

# Runner (uid 65532): registry login for pulls and pushes, and its BuildKit client certificate.
printf '{"localhost:5000":{"username":"opngw","password":"%s"},"registry:5000":{"username":"opngw","password":"%s"}}\n' \
  "$OPNGW_REGISTRY_PASSWORD" "$OPNGW_REGISTRY_PASSWORD" >"$RUNNER_DIR/registry-auth.json"
cp "$LOCAL_PKI/ca.crt" "$LOCAL_PKI/runner.crt" "$LOCAL_PKI/runner.key" "$RUNNER_DIR/buildkit/"
chmod 600 "$RUNNER_DIR/registry-auth.json" "$RUNNER_DIR/buildkit/runner.key"
as_owner 65532 "$RUNNER_DIR" "$RUNNER_DIR/registry-auth.json" "$RUNNER_DIR/buildkit" \
  "$RUNNER_DIR/buildkit"/*

# 5. Rootless BuildKit creates user namespaces. Ubuntu 23.10+ restricts that for unconfined
#    processes; a dedicated AppArmor profile allows it for the BuildKit container only instead of
#    lifting the restriction for the whole host.
BUILDKIT_APPARMOR="unconfined"
if [[ -n "$OPNGW_UPDATER" ]]; then
  # The updater cannot load host profiles; the one of the last run on the host stays.
  BUILDKIT_APPARMOR="${EXISTING_BUILDKIT_APPARMOR:-unconfined}"
elif [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == "1" ]]; then
  profile="$(cat <<'EOT'
# opngw: rootless BuildKit may create user namespaces (installed by opngw install.sh).
abi <abi/4.0>,
include <tunables/global>

profile opngw-buildkit flags=(unconfined) {
  userns,
}
EOT
)"
  if [[ $EUID -eq 0 ]]; then
    printf '%s\n' "$profile" >/etc/apparmor.d/opngw-buildkit
    apparmor_parser -r /etc/apparmor.d/opngw-buildkit
  else
    printf '%s\n' "$profile" | sudo tee /etc/apparmor.d/opngw-buildkit >/dev/null
    sudo apparmor_parser -r /etc/apparmor.d/opngw-buildkit
  fi
  BUILDKIT_APPARMOR="opngw-buildkit"
fi
if grep -q '^BUILDKIT_APPARMOR=' "$ENV_FILE"; then
  sed -i.bak "s/^BUILDKIT_APPARMOR=.*/BUILDKIT_APPARMOR=${BUILDKIT_APPARMOR}/" "$ENV_FILE" && rm -f "${ENV_FILE:?}.bak"
else
  echo "BUILDKIT_APPARMOR=${BUILDKIT_APPARMOR}" >>"$ENV_FILE"
fi

# 6. Network isolation of hosted applications (ADR-0072): their networks reach their own
#    components, the internet and the gateway through public addresses; not other tenants, the
#    platform's services, the host or private ranges. Applied after every start of Docker.
root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
# gVisor's runsc in /usr/local/lib/opngw/gvisor/<release>, registered with the Docker Engine.
install_gvisor() {
  local arch sha dir url tmp
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 sha="$GVISOR_SHA256_X86_64" ;;
    aarch64 | arm64) arch=aarch64 sha="$GVISOR_SHA256_AARCH64" ;;
    *)
      echo "Error: gVisor is available for x86_64 and aarch64 only, not $(uname -m)." >&2
      exit 1
      ;;
  esac
  dir="/usr/local/lib/opngw/gvisor/${GVISOR_RELEASE}"
  if [[ ! -x "${dir}/runsc" ]]; then
    url="https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/${arch}/gvisor.tar.bz2"
    tmp="$(mktemp -d)"
    echo "Installing gVisor ${GVISOR_RELEASE} (${arch})..."
    curl -fsSL -o "${tmp}/gvisor.tar.bz2" "$url"
    if ! echo "${sha}  ${tmp}/gvisor.tar.bz2" | sha256sum -c - >/dev/null 2>&1; then
      rm -rf "$tmp"
      echo "Error: the gVisor tarball does not match its pinned SHA-256; nothing installed." >&2
      exit 1
    fi
    root install -d -m 755 "$dir"
    root tar -xjf "${tmp}/gvisor.tar.bz2" -C "$dir" --no-same-owner
    rm -rf "$tmp"
  fi
  # runsc writes its runtime into /etc/docker/daemon.json; the Engine reloads runtimes on SIGHUP.
  root "${dir}/runsc" install --runtime runsc >/dev/null
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet docker; then
    root systemctl reload docker
  else
    root pkill -HUP -x dockerd || true
  fi
  echo "gVisor ${GVISOR_RELEASE} is the Docker Engine's runtime runsc."
}
if [[ -n "$OPNGW_UPDATER" ]]; then
  # The updater has no access to the host's systemd; the firewall of the last run on the host
  # stays in place (run ./install.sh --update on the host to renew it).
  echo "Host firewall (opngw-firewall.service) left as installed on the host."
elif command -v iptables >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
  root install -m 755 "$ROOT_DIR/deploy/host/opngw-firewall.sh" /usr/local/sbin/opngw-firewall
  root install -m 644 "$ROOT_DIR/deploy/systemd/opngw-firewall.service" \
    /etc/systemd/system/opngw-firewall.service
  root install -d -m 755 /etc/opngw
  printf 'OPNGW_TENANT_SUBNETS=%s\n' "$OPNGW_TENANT_SUBNETS" | root tee /etc/opngw/firewall.env >/dev/null
  root systemctl daemon-reload
  root systemctl enable opngw-firewall.service >/dev/null
  root systemctl restart opngw-firewall.service
else
  echo "WARNING: iptables or systemd is missing; hosted applications are not isolated from the" >&2
  echo "         host's network (see docs/adr/0072-tenant-network-isolation.md)." >&2
fi

# 7. gVisor (ADR-0169, --sandbox gvisor): the pinned runsc, checked against its SHA-256, as the
#    Docker Engine's runtime `runsc`. The runner probes it before it runs anything under it.
if [[ "$SANDBOX" == "gvisor" ]]; then
  if [[ -n "$OPNGW_UPDATER" ]]; then
    echo "gVisor left as installed on the host (run ./install.sh --update on the host to renew it)."
  else
    install_gvisor
  fi
fi

# Readable inside distroless / non-root containers
chmod 644 "${CONFIG_DIR}/control.toml" "${CONFIG_DIR}/gateway.toml"
# Files of the former Caddy/HAProxy setup are no longer used.
rm -f "${CONFIG_DIR:?}/Caddyfile" "${CONFIG_DIR:?}/haproxy.cfg"

echo ""
echo "Configuration written to ${CONFIG_DIR} and ${ENV_FILE}."
if [[ "$CONFIGURE_ONLY" == "true" ]]; then
  echo "Configured only (--configure-only): start with docker compose up -d in ${ROOT_DIR}."
  exit 0
fi

cd "$ROOT_DIR"
if [[ "$BUILD_IMAGES" == "true" ]]; then
  echo "Building opngw container images (control, gateway, runner, console, platform, login; the last four from their repositories on GitHub)..."
  # The storage and database nodes use the runner's (agent) image.
  services=(control gateway runner console platform login updater)
  mem_mib="$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 0)"
  if [[ "$mem_mib" -gt 0 && "$mem_mib" -lt 8192 ]]; then
    # Building everything at once with full LTO needs more memory than small servers have (the
    # compiler gets killed): one image at a time, two jobs, no cross-crate LTO.
    echo "  ${mem_mib} MiB of memory: building one image at a time with a lighter release profile."
    for service in "${services[@]}"; do
      docker compose build \
        --build-arg CARGO_PROFILE_RELEASE_LTO=false \
        --build-arg CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        --build-arg CARGO_BUILD_JOBS="${OPNGW_BUILD_JOBS:-2}" \
        "$service"
    done
  else
    docker compose build "${services[@]}"
  fi
else
  echo "Pulling opngw ${OPNGW_TAG} from ${OPNGW_REGISTRY}..."
  if ! docker compose pull; then
    echo "Error: the images of opngw ${OPNGW_TAG} could not be pulled from ${OPNGW_REGISTRY}." >&2
    echo "       Build them from source instead: add --build." >&2
    exit 1
  fi
fi

# Stream's transcoder with --build (the runners pull the published one otherwise).
if [[ -n "$STREAM_HOST" && "$BUILD_IMAGES" == "true" ]]; then
  docker build -q -t "${OPNGW_REGISTRY}/opngw-transcoder:${OPNGW_TAG}" deploy/transcoder >/dev/null \
    || echo "Warning: the transcoder image could not be built; Stream videos stay queued." >&2
fi

# workerd for the runner's isolate hosts (ADR-0086): the release's image pinned by digest, or
# built from the agent's tagged repository with --build. Without it no isolates are offered.
if [[ -z "$OPNGW_WORKERD_IMAGE" ]]; then
  WORKERD_REF="${OPNGW_REGISTRY}/workerd:${OPNGW_TAG}"
  if [[ "$BUILD_IMAGES" == "true" ]]; then
    AGENT_REF="${OPNGW_AGENT_REF:-$(sed -n 's/.*OPNGW_AGENT_REF:-\(v[0-9][^}]*\)}.*/\1/p' docker-compose.yml | head -n 1)}"
    if docker build -q --target workerd -t "$WORKERD_REF" \
        "https://github.com/benouarets-dev/opngw-agent.git#${AGENT_REF}" >/dev/null; then
      OPNGW_WORKERD_IMAGE="$WORKERD_REF"
    fi
  elif docker pull -q "$WORKERD_REF" >/dev/null 2>&1; then
    OPNGW_WORKERD_IMAGE="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' \
      "$WORKERD_REF" | grep -m 1 "^${OPNGW_REGISTRY}/workerd@" || true)"
  fi
  if [[ -n "$OPNGW_WORKERD_IMAGE" ]]; then
    sed -i.bak "s|^OPNGW_WORKERD_IMAGE=.*|OPNGW_WORKERD_IMAGE=${OPNGW_WORKERD_IMAGE}|" "$ENV_FILE" \
      && rm -f "${ENV_FILE:?}.bak"
  else
    echo "Warning: no workerd image (${WORKERD_REF}); isolate components will not run." >&2
  fi
fi

# The `opngw` network needs a fixed subnet (published ports of hosted applications); an older
# installation created it without one.
EXISTING_SUBNET="$(docker network inspect opngw --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)"
if [[ -n "$EXISTING_SUBNET" && "$EXISTING_SUBNET" != "$OPNGW_SUBNET" ]]; then
  if [[ -n "$OPNGW_UPDATER" ]]; then
    echo "Error: the opngw network needs the subnet ${OPNGW_SUBNET}, which stops every service." >&2
    echo "       Run ./install.sh --update on the host once." >&2
    exit 1
  fi
  echo "Recreating the opngw network with subnet ${OPNGW_SUBNET}..."
  docker compose down
  docker network rm opngw >/dev/null
fi

# A volume takes its owner from the image only when it is created: installations whose images
# lacked /var/lib/opngw-dns have a root-owned `dns` volume, which the runner (65532) cannot write
# its DNS file to (internal DNS of containers broken). Hand it to the runner's user once.
if docker volume inspect opngw_dns >/dev/null 2>&1 \
    && [[ "$(docker run --rm -v opngw_dns:/d alpine:3.21 stat -c %u /d 2>/dev/null)" == "0" ]]; then
  echo "Handing the dns volume to the runner's user (65532)..."
  docker run --rm -u 0 -v opngw_dns:/d alpine:3.21 chown 65532:65532 /d \
    || echo "Warning: the dns volume could not be handed over; containers get no internal DNS." >&2
fi

echo "Starting opngw stack..."
if [[ -n "$OPNGW_UPDATER" ]]; then
  # The updater recreates itself last, after reporting the outcome (deploy/updater/updater.sh).
  mapfile -t services < <(docker compose config --services | grep -vx updater)
  docker compose up -d --remove-orphans "${services[@]}"
else
  docker compose up -d --remove-orphans
fi
bash "$ROOT_DIR/deploy/updater/buildkit-reload.sh" "$ROOT_DIR" || true

echo "Waiting for gateway readiness..."
READY="false"
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:9090/readyz" >/dev/null 2>&1; then
    READY="true"
    break
  fi
  sleep 2
done

# Export Sync CA certificate for joining external nodes later.
if docker compose exec -T control cat /shared/sync-ca.pem >"${CONFIG_DIR}/sync-ca.pem" 2>/dev/null || \
   docker run --rm -v opngw_shared:/shared:ro alpine:3.21 cat /shared/sync-ca.pem >"${CONFIG_DIR}/sync-ca.pem" 2>/dev/null; then
  chmod 644 "${CONFIG_DIR}/sync-ca.pem"
fi

# opngw-control logs the setup token once, when it creates it (first start without users); it
# stays valid across restarts and updates until the first admin exists, but only its hash is
# stored, so a recreated container cannot log it again (`setup-token --rotate` prints a new one).
SETUP_TOKEN="$(docker compose logs control 2>/dev/null | grep -oE 'setup_token=[^[:space:]"]+|"setup_token":"[^"]+"' | tail -n 1 || true)"

echo ""
echo "=================================================================="
echo " opngw installation complete"
echo "=================================================================="
if [[ "$READY" != "true" ]]; then
  echo " Warning: gateway did not report /readyz within 120s. Check: docker compose logs"
fi
echo ""
if [[ "$BUILDKIT_MODE" == "privileged" ]]; then
  echo " BuildKit:         privileged (--buildkit privileged), not rootless"
fi
echo " Tenant console:   ${CONSOLE_ORIGIN} (served by the gateway: ${CONSOLE_LETSENCRYPT})"
if [[ "$CONSOLE_LETSENCRYPT" == "false" ]]; then
  echo "   -> Opted out of Let's Encrypt. Point NetBird Reverse Proxy to http://${CONSOLE_BIND}"
fi
echo " Platform console: ${PLATFORM_ORIGIN} (served by the gateway: ${PLATFORM_LETSENCRYPT})"
if [[ "$PLATFORM_LETSENCRYPT" == "false" ]]; then
  echo "   -> Opted out of Let's Encrypt. Point NetBird Reverse Proxy to http://${PLATFORM_BIND}"
fi
if [[ "$INTERNAL_ACME" == "true" ]]; then
  echo " ACME directory:   https://${SYNC_HOST}:8446/acme/platform/directory (host ${INTERNAL_ACME_BIND})"
  echo "   -> Certificates come from this installation's root CA: trust ${CONFIG_DIR}/sync-ca.pem"
  echo "      on the devices and browsers that use it."
elif [[ -n "$ACME_DIRECTORY_URL" ]]; then
  echo " ACME directory:   ${ACME_DIRECTORY_URL} (private CA)"
fi
if [[ "$CONTROL_DB_URL" == sqlite:* ]]; then
  echo " Control database: SQLite (one instance; PostgreSQL with --database-url or --postgres)"
else
  echo " Control database: PostgreSQL, ${CONTROL_REPLICAS} control plane instance(s) (ADR-0151)"
fi
if [[ "$PUBLIC_STORAGE" == "true" ]]; then
  echo " Object storage:   https://${STORAGE_DOMAIN} (S3, path-style; buckets and keys in the console)"
else
  echo " Object storage:   applications only, through bindings (public with --public-storage)"
fi
if [[ "$PUBLIC_DATABASE" == "true" ]]; then
  echo " SQLite databases: https://${DATABASE_DOMAIN} (query API; databases and tokens in the console)"
else
  echo " SQLite databases: applications only, through bindings (public with --public-database)"
fi
echo " Image registry:   ${REGISTRY_DOMAIN} (docker push ${REGISTRY_DOMAIN}/<organization>/<image>;"
echo "                   sign in with: opngw registry login ${REGISTRY_DOMAIN})"
echo ""
if [[ -n "$SETUP_TOKEN" ]]; then
  echo " First-time setup token (open ${PLATFORM_ORIGIN}/setup):"
  echo "   ${SETUP_TOKEN}"
else
  echo " First-time setup token (if not already initialized; open ${PLATFORM_ORIGIN}/setup):"
  echo "   docker compose logs control | grep setup_token"
  echo "   or print a fresh one (the previous one stops working):"
  echo "   docker compose exec control opngw-control setup-token --rotate"
fi
echo ""
echo " Expanding with external gateway or edge nodes:"
echo "   1. Copy ${CONFIG_DIR}/sync-ca.pem to the remote node."
echo "   2. Point [sync] endpoint = \"https://${SYNC_HOST}:8444\" with ca = \"sync-ca.pem\"."
echo "   3. Pass OPNGW_EXTERNAL_GATEWAY_KEY or OPNGW_EXTERNAL_EDGE_KEY (from .env), or create"
echo "      a dedicated setup key in ${PLATFORM_ORIGIN} -> Nodes -> Setup keys."
echo "   4. Approve the new node in the platform console."
echo "=================================================================="
