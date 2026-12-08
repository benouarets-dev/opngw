#!/usr/bin/env bash
# ROADMAP M18 outcome on TST (variant B): the monorepo of scripts/e2e-devhost/monorepo (`shop`
# with a UI, an API and a workflow, `billing` with a gRPC service) on a lab Git server on the TST
# host, deployed by `git push` and one `POST …/applications/{id}/deployments` per application,
# which builds every component from the repository (ADR-0058) with TST's BuildKit.
#
# Run it only with a go for TST: it changes the installation for the duration of the test (a
# compose file with the Git server, BuildKit resolving and trusting it) and restores it at the end.
#
#   scripts/e2e-tst/m18-monorepo.sh           # everything, then clean up
#   TST_KEEP=1 scripts/e2e-tst/m18-monorepo.sh  # leave the applications and the lab running
#   scripts/e2e-tst/m18-monorepo.sh down      # clean up a kept run
#
# Checks (as step monorepo of scripts/e2e-devhost.sh):
#   1. one push → exactly one new deployment per application with a build per component, all
#      succeeded, the serving components running;
#   2. an order goes end to end: client → web (public route) → api over the private network
#      (OPNGW_COMPONENTS, a caller token checked with verifyCaller, mTLS) → SQLite and the
#      workflow `fulfil` → api again → payments over the service binding (gRPC, HTTP/2, trailers);
#   3. api has no public host (only web's host is routed, internal names are not served);
#   4. a caller token of billing's payments is refused by the shop's api (403);
#   5. web's answers never contain an internal name;
#   6. a second push that changes only api → one new deployment of `shop`, requests through web
#      during the switch all succeed, web stays routed;
#   7. NOTE: whether the deployment says per component that it was rebuilt or reused;
#   8. a rollback to the first shop deployment (`POST …/deployments/{first}/redeploy`): api
#      answers v1 again, requests through web keep succeeding; the deployment's commit_sha and
#      the api's OpenAPI document are those of the first commit.
#
# Since deployments are pinned to a commit (ADR-0054 addendum 2026-12-08) the control plane
# resolves the branch on the Git server itself: it must reach it (`allow_private_repositories =
# true` in [hosting] for a server on a private address) and trust its certificate (the control
# plane trusts the public web PKI only, so the lab server needs a publicly trusted certificate or
# the control plane a way to trust the lab CA). Neither is set up by this script yet.
#
# Settings (environment):
#   TST_SSH         ssh destination of the TST host (default opngw-tst)
#   TST_DIR         the installation's directory there (default /opt/opngw)
#   TST_ADDRESS     the address the gateway answers on (default 10.0.0.51)
#   TST_API         management API (default https://app.opngw.lab)
#   TST_TENANT      tenant slug (default default)
#   TST_DOMAIN      domain of the shop's route (default app.lab: shop-m18.app.lab)
#   OPNGW_CA_FILE   TST's root CA (default ~/.config/opngw/tst-root-ca.pem)
#   OPNGW_SDK_DIR   opngw-sdk checkout (default ../opngw-sdk), E2E_SDK_REF its commit (HEAD)
#   TST_RESULTS     result directory (default $TMPDIR/opngw-tst-m18)
# The API token is the opngw CLI's login (~/.config/opngw/config.json); it is never printed.
#
# Needs: the control plane fix that keeps the stored manifest for repositories outside GitHub
# (deployments of such a source are refused before it).
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)

ssh_host=${TST_SSH:-opngw-tst}
dir=${TST_DIR:-/opt/opngw}
address=${TST_ADDRESS:-10.0.0.51}
api=${TST_API:-https://app.opngw.lab}
tenant_slug=${TST_TENANT:-default}
domain=${TST_DOMAIN:-app.lab}
ca=${OPNGW_CA_FILE:-$HOME/.config/opngw/tst-root-ca.pem}
sdk_repo=${OPNGW_SDK_DIR:-$ROOT/../opngw-sdk}
results=${TST_RESULTS:-${TMPDIR:-/tmp}/opngw-tst-m18}
lab=/srv/tst/m18-monorepo
git_host=git.m18.lab
shop_host=shop-m18.$domain
repository=https://$git_host/e2e/monorepo

remote() { ssh -o BatchMode=yes "$ssh_host" "$@"; }
say() { printf '\n== %s\n' "$*" >&2; }

# The CLI's login token, only ever in a curl config read from stdin.
token=$(jq -r .token "$HOME/.config/opngw/config.json")
[[ -n "$token" && "$token" != null ]] || { echo "no opngw login (opngw login)" >&2; exit 1; }
mgmt() { # method path [body]
  local out status
  out=$(mktemp)
  status=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sS --cacert "$ca" -K - \
    -X "$1" -H 'content-type: application/json' ${3:+--data "$3"} -o "$out" -w '%{http_code}' "$api/api/v1$2")
  cat "$out"; rm -f "$out"
  [[ $status == 2* ]] || { echo "$1 $2: HTTP $status" >&2; return 1; }
}
# A request to the shop through TST's gateway (the route's certificate is not checked: the
# content is).
web() { # method path [body] → "status body"
  curl -sk --resolve "$shop_host:443:$address" -X "$1" -H 'content-type: application/json' \
    ${3:+--data "$3"} -w '\n%{http_code}' "https://$shop_host$2" --max-time 60 || printf '\n000'
}
gateway_status() { # host path
  curl -sk --resolve "$1:443:$address" -o /dev/null -w '%{http_code}' "https://$1$2" --max-time 20 || echo 000
}

tenant() {
  mgmt GET /me | jq -r --arg slug "$tenant_slug" '[.organizations[].tenants[].tenant | select(.slug == $slug)][0].id'
}

# The lab: the stand-in's Git server (ghstub, Git over HTTPS as git.m18.lab with a lab CA) on the
# installation's network, BuildKit resolving and trusting it. Nothing of the stand-in's GitHub
# API is used in variant B.
lab_up() {
  say "lab Git server on $ssh_host ($git_host)"
  COPYFILE_DISABLE=1 tar -C "$ROOT/scripts/e2e-devhost/ghstub" -cf - . | remote "set -e
    mkdir -p '$lab/ghstub' && tar -xf - -C '$lab/ghstub' && docker build -q -t e2e/ghstub:local '$lab/ghstub' >/dev/null"
  remote "bash -s" >&2 <<SH
set -e
cd '$lab'
subnet=\$(sed -n 's/^OPNGW_SUBNET=//p' '$dir/.env'); ip="\${subnet%.*/*}.252"
# BuildKit is only on the build network (opngw-build): the Git server joins it too.
subnet=\$(sed -n 's/^OPNGW_BUILD_SUBNET=//p' '$dir/.env'); subnet=\${subnet:-10.234.255.0/24}
build_ip="\${subnet%.*/*}.252"
mkdir -p tls
if [ ! -f tls/tls.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
    -subj '/CN=opngw m18 lab CA' -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$git_host \
    -keyout tls/tls.key -out tls.csr 2>/dev/null
  printf 'subjectAltName=DNS:$git_host\nextendedKeyUsage=serverAuth\n' > tls.ext
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile tls.ext \
    -out tls/tls.crt 2>/dev/null
  chmod 644 tls/tls.key
  openssl rand -hex 32 > webhook-secret
fi
image=\$(cd '$dir' && docker compose config --format json | jq -r .services.buildkit.image)
docker run --rm --entrypoint cat "\$image" /etc/ssl/certs/ca-certificates.crt > ca-bundle.crt
cat ca.crt >> ca-bundle.crt
cat > '$dir/m18-lab.yml' <<YAML
# Generated by opngw scripts/e2e-tst/m18-monorepo.sh; removed by its cleanup.
services:
  ghstub:
    image: e2e/ghstub:local
    restart: unless-stopped
    networks:
      opngw: { ipv4_address: \$ip }
      build: { ipv4_address: \$build_ip }
    environment:
      GHSTUB_TLS_DIR: /tls
      GHSTUB_WEBHOOK_SECRET_FILE: /run/e2e/webhook-secret
    volumes:
      - $lab/tls:/tls:ro
      - $lab/webhook-secret:/run/e2e/webhook-secret:ro
      - m18-git:/srv/git
  buildkit:
    extra_hosts: ['$git_host:\$build_ip']
    volumes:
      - $lab/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro
volumes:
  m18-git: {}
YAML
cd '$dir'
files=\$(sed -n 's/^COMPOSE_FILE=//p' .env)
echo "\$files" > '$lab/compose-files-before'
case ":\$files:" in *:m18-lab.yml:*) ;; *)
  sed -i '/^COMPOSE_FILE=/d' .env
  echo "COMPOSE_FILE=\${files:-docker-compose.yml}:m18-lab.yml" >> .env ;;
esac
docker compose up -d ghstub buildkit runner >/dev/null 2>&1
echo "\$ip" > '$lab/ip'
SH
}

lab_down() {
  say "removing the lab from $ssh_host"
  remote "bash -s" >&2 <<SH || true
cd '$dir' || exit 0
[ -f m18-lab.yml ] || exit 0
docker compose rm -sf ghstub >/dev/null 2>&1 || true
before=\$(cat '$lab/compose-files-before' 2>/dev/null || true)
sed -i '/^COMPOSE_FILE=/d' .env
[ -z "\$before" ] || echo "COMPOSE_FILE=\$before" >> .env
rm -f m18-lab.yml
docker compose up -d buildkit runner >/dev/null 2>&1
docker volume ls -q | grep -E '_m18-git\$' | xargs -r docker volume rm >/dev/null 2>&1 || true
rm -rf '$lab'
SH
}

# The monorepo with the SDK staged, as a work tree on the TST host.
stage() {
  say "monorepo with opngw-sdk ${E2E_SDK_REF:-HEAD}"
  local work
  work=$(mktemp -d)
  cp -R "$ROOT/scripts/e2e-devhost/monorepo/." "$work/"
  mkdir -p "$work/.sdk"
  git -C "$sdk_repo" archive "${E2E_SDK_REF:-HEAD}" | tar -x -C "$work/.sdk"
  (cd "$work/.sdk/js" && pnpm install --frozen-lockfile --silent && cd sdk && pnpm -s build) >&2
  for app in shop billing; do
    mkdir -p "$work/apps/$app/sdk-go"
    cp "$work/.sdk/go.mod" "$work"/.sdk/*.go "$work/apps/$app/sdk-go/"
    rm -f "$work"/apps/$app/sdk-go/*_test.go
  done
  mkdir -p "$work/apps/shop/web/node_modules/@opngw/sdk"
  cp -R "$work/.sdk/js/sdk/dist" "$work/.sdk/js/sdk/package.json" "$work/apps/shop/web/node_modules/@opngw/sdk/"
  rm -rf "$work/.sdk"
  sed -i "s/__DOMAIN__/$domain/g; s/host: shop\\.$domain/host: $shop_host/" "$work"/apps/*/opngw.yaml
  remote "rm -rf '$lab/work' && mkdir -p '$lab/work'"
  COPYFILE_DISABLE=1 tar -C "$work" -cf - . | remote "tar -xf - -C '$lab/work' && cd '$lab/work' && git init -q -b main ."
  rm -rf "$work"
}

commit_push() { # message → commit
  remote "set -e; cd '$lab/work'; git add -A >/dev/null
    git -c user.name=e2e -c user.email=e2e@m18.lab commit -q -m '$1' >/dev/null
    git push -q http://\$(cat '$lab/ip'):8080/e2e/monorepo.git HEAD:main >/dev/null 2>&1
    git rev-parse HEAD"
}

deployment_ids() { # app id
  mgmt GET "/tenants/$tid/applications/$1/deployments?api-version=1&limit=100" | jq -r '.deployments[].id' | sort
}

wait_deployment() { # app id, deployment id → final view (with builds and containers)
  local view status
  for _ in $(seq 1 360); do
    view=$(mgmt GET "/tenants/$tid/applications/$1/deployments/$2?api-version=1")
    status=$(jq -r .status <<<"$view")
    case "$status" in succeeded | failed | cancelled | superseded) break ;; esac
    sleep 5
  done
  echo "$view"
}

# One push: a POST per application (re-read from the repository and built), one new deployment
# each; prints {app: view}.
deploy_all() { # label, apps...
  local label=$1 app id before new out="{}"
  shift
  for app in "$@"; do
    id=${ids[$app]}
    before=$(deployment_ids "$id")
    mgmt POST "/tenants/$tid/applications/$id/deployments?api-version=1" '{"environment":"production"}' >/dev/null
    new=$(comm -13 <(echo "$before") <(deployment_ids "$id"))
    local view
    view=$(wait_deployment "$id" "$(tail -n 1 <<<"$new")")
    out=$(jq --arg app "$app" --argjson n "$(grep -c . <<<"$new")" --argjson v "$view" \
      '.[$app] = {new_deployments: $n, deployment: $v.id, status: $v.status, message: $v.message,
        builds: [$v.builds[]? | {component, status, digest, error}],
        running: [$v.containers[]? | select(.current) | .component] | unique}' <<<"$out")
  done
  echo "$out" | tee "$results/push-$label.json"
}

ensure_apps() {
  declare -gA ids
  local app manifest id
  for app in billing shop; do
    manifest=$(remote "cat '$lab/work/apps/$app/opngw.yaml'")
    id=$(mgmt GET "/tenants/$tid/applications?api-version=1&q=$app" \
      | jq -r --arg n "$app" '(.applications // .)[] | select(.name == $n) | .id' | head -n 1)
    if [[ -z "$id" ]]; then
      id=$(mgmt POST "/tenants/$tid/applications?api-version=1" "$(jq -n --arg m "$manifest" '{manifest: $m}')" | jq -r .id)
    fi
    mgmt PUT "/tenants/$tid/applications/$id/source" \
      "$(jq -n --arg r "$repository" --arg p "apps/$app" '{repository: $r, branch: "main", path: $p}')" >/dev/null
    ids[$app]=$id
  done
}

down() {
  tid=$(tenant)
  local app id
  for app in shop billing; do
    id=$(mgmt GET "/tenants/$tid/applications?api-version=1&q=$app" \
      | jq -r --arg n "$app" '(.applications // .)[] | select(.name == $n) | .id' | head -n 1) || true
    [[ -z "${id:-}" ]] || mgmt DELETE "/tenants/$tid/applications/$id?api-version=1" >/dev/null || true
  done
  lab_down
}

if [[ "${1:-}" == down ]]; then down; exit 0; fi
mkdir -p "$results"
[[ "${TST_KEEP:-0}" == 1 ]] || trap down EXIT
tid=$(tenant)
lab_up
stage
sha=$(commit_push "shop and billing")
first_sha=$sha
ensure_apps
failed=0

say "1: one push ($sha) deploys both applications, every component built from the repository"
push1=$(deploy_all first billing shop)
jq -e '.billing.new_deployments == 1 and .shop.new_deployments == 1
  and .billing.status == "succeeded" and .shop.status == "succeeded"
  and ([.shop.builds[].component] | sort) == ["api","fulfil","web"] and ([.billing.builds[].component]) == ["payments"]
  and all(.[].builds[]; .status == "succeeded")
  and (.shop.running | index("web") and index("api")) and (.billing.running | index("payments"))' <<<"$push1" >/dev/null \
  && echo "check 1: ok" >&2 || { echo "check 1: FAILED" >&2; failed=1; }

say "2: an order end to end"
created=$(web POST /api/orders '{"item":"book"}')
order=$(head -n 1 <<<"$created" | jq -r .id)
fulfilled=""
for _ in $(seq 1 100); do
  got=$(web GET "/api/orders/$order")
  if head -n 1 <<<"$got" | jq -e '.status == "fulfilled"' >/dev/null 2>&1; then fulfilled=$(head -n 1 <<<"$got"); break; fi
  sleep 3
done
echo "$created" "$fulfilled" >"$results/order.txt"
jq -e --arg id "$order" '.receipt == ("paid-" + $id)' <<<"${fulfilled:-null}" >/dev/null \
  && echo "check 2: ok ($fulfilled)" >&2 || { echo "check 2: FAILED ($created / ${got:-})" >&2; failed=1; }

say "3: api has no public host"
routes=$(mgmt GET "/tenants/$tid/managed-routes" | jq -c --arg id "${ids[shop]}" '[.[] | select(.application_id == $id) | .host]')
probes=""
for host in api.shop.internal api.production.shop.internal "api.$domain"; do probes+="$host=$(gateway_status "$host" /version) "; done
probes+="orders-on-web=$(web GET /orders | tail -n 1)"
echo "$routes $probes" | tee "$results/api-public.txt" >&2
[[ $routes == "[\"$shop_host\"]" ]] && ! grep -qE '=(2|000)[0-9]*( |$)' <<<"$probes" \
  && echo "check 3: ok" >&2 || { echo "check 3: FAILED" >&2; failed=1; }

say "4: billing's caller token refused by the shop's api"
foreign=$(web GET /api/probe/foreign)
echo "$foreign" >"$results/foreign.txt"
head -n 1 <<<"$foreign" | jq -e --arg b "${ids[billing]}" '.status == 403 and (.token_by | endswith("/" + $b + "/production/payments"))' >/dev/null \
  && echo "check 4: ok" >&2 || { echo "check 4: FAILED ($foreign)" >&2; failed=1; }

say "5: no internal names in web's answers"
page=$(web GET /)
if grep -q '\.internal' <<<"$page$created$fulfilled$foreign"; then echo "check 5: FAILED" >&2; failed=1; else echo "check 5: ok" >&2; fi

say "6: a change to api only, deployed while requests go through web"
remote "cd '$lab/work' && sed -i 's/^const version = \"v1\"/const version = \"v2\"/' apps/shop/api/main.go \
  && sed -i 's/^  version: v1\$/  version: v2/' apps/shop/api/openapi.yaml"
sha=$(commit_push "api v2")
: >"$results/switch.txt"
( while [[ ! -f "$results/switch.stop" ]]; do
    r=$(web GET /api/version); echo "$(date +%s.%N) $(tail -n 1 <<<"$r") $(head -n 1 <<<"$r" | jq -r .api 2>/dev/null)" >>"$results/switch.txt"
    sleep 0.2
  done ) &
loop=$!
sleep 5
push2=$(deploy_all second shop)
for _ in $(seq 1 120); do
  tail -n 10 "$results/switch.txt" | awk '$3 != "v2" {bad=1} END {exit bad}' && [[ $(wc -l <"$results/switch.txt") -gt 10 ]] && break
  sleep 1
done
touch "$results/switch.stop"; wait "$loop" || true; rm -f "$results/switch.stop"
total=$(wc -l <"$results/switch.txt")
bad=$(awk '$2 != 200' "$results/switch.txt" | wc -l)
echo "requests $total, failed $bad, versions $(awk '{print $3}' "$results/switch.txt" | uniq -c | tr -s ' \n' ' ')" >&2
jq -e '.shop.new_deployments == 1 and .shop.status == "succeeded"' <<<"$push2" >/dev/null && [[ $bad == 0 && $total -gt 20 ]] \
  && [[ $(tail -n 1 "$results/switch.txt" | awk '{print $3}') == v2 ]] \
  && echo "check 6: ok" >&2 || { echo "check 6: FAILED" >&2; failed=1; }

if jq -e '[.shop.builds[] | has("reused") or has("cached") or has("rebuilt")] | any' <<<"$push2" >/dev/null; then
  echo "check 7: $(jq -c '.shop.builds' <<<"$push2")" >&2
else
  echo "NOTE check 7: the deployment lists a build per component ($(jq -r '[.shop.builds[].component] | join(", ")' <<<"$push2")) and has no rebuilt/reused field; every deployment builds every component" >&2
fi
say "8: rollback to the first shop deployment while requests go through web"
first=$(jq -r .shop.deployment <<<"$push1")
: >"$results/rollback.txt"
( while [[ ! -f "$results/rollback.stop" ]]; do
    r=$(web GET /api/version); echo "$(date +%s.%N) $(tail -n 1 <<<"$r") $(head -n 1 <<<"$r" | jq -r .api 2>/dev/null)" >>"$results/rollback.txt"
    sleep 0.2
  done ) &
loop=$!
sleep 3
back=$(mgmt POST "/tenants/$tid/applications/${ids[shop]}/deployments/$first/redeploy?api-version=1" '{}' | jq -r .id)
view=$(wait_deployment "${ids[shop]}" "$back")
for _ in $(seq 1 120); do
  tail -n 10 "$results/rollback.txt" | awk '$3 != "v1" {bad=1} END {exit bad}' && [[ $(wc -l <"$results/rollback.txt") -gt 10 ]] && break
  sleep 1
done
touch "$results/rollback.stop"; wait "$loop" || true; rm -f "$results/rollback.stop"
total=$(wc -l <"$results/rollback.txt")
bad=$(awk '$2 != 200' "$results/rollback.txt" | wc -l)
echo "requests $total, failed $bad, versions $(awk '{print $3}' "$results/rollback.txt" | uniq -c | tr -s ' \n' ' ')" >&2
openapi=$(mgmt GET "/tenants/$tid/applications/${ids[shop]}/environments/production/openapi/api" | jq -r '.info.version' || echo error)
[[ $(jq -r .status <<<"$view") == succeeded && $bad == 0 && $total -gt 10 ]] \
  && [[ $(tail -n 1 "$results/rollback.txt" | awk '{print $3}') == v1 ]] \
  && echo "check 8: ok (api v1 again)" >&2 || { echo "check 8: FAILED" >&2; failed=1; }
if jq -e 'has("commit_sha")' <<<"$view" >/dev/null; then
  if [[ $(jq -r .commit_sha <<<"$view") == "$first_sha" && $openapi == v1 ]]; then
    echo "check 8 commit pinning: ok (commit_sha = first commit, OpenAPI v1)" >&2
  else
    echo "check 8 commit pinning: FAILED (commit_sha $(jq -r .commit_sha <<<"$view"), expected $first_sha; OpenAPI $openapi)" >&2; failed=1
  fi
else
  echo "NOTE check 8: pending commit pinning — the deployment has no commit_sha; OpenAPI after the rollback: $openapi (first commit: v1)" >&2
fi

say "results in $results"
exit "$failed"
