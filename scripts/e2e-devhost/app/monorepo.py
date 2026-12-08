"""Step monorepo of scripts/e2e-devhost.sh (ROADMAP M18 outcome): a monorepo with a UI, an API and
a workflow (application `shop`) and a gRPC service (application `billing`) on a lab Git server,
connected through the GitHub App push path (ADR-0058, ADR-0059) to a stand-in for GitHub
(scripts/e2e-devhost/ghstub), deployed by one push each.

  driver.py monorepo-setup         the GitHub App from the stand-in's manifest conversion, its
                                   installation bound to the organization, `billing` and `shop`
                                   imported from the repository with automatic deployment
  driver.py monorepo-push <label>  a signed push event for E2E_PUSH_SHA (the script pushed it):
                                   exactly one new deployment per application with a build per
                                   component, all succeeded, the serving components ready
  driver.py monorepo-check         one order end to end (web → api → SQLite + workflow → api →
                                   payments over gRPC), api without a public host, a caller token
                                   of billing refused by the shop's api, no internal name in web's
                                   answers
  driver.py monorepo-switch <label>  the push of a change to api only while requests go through web
                                   the whole time: one new deployment of the whole application, no
                                   failed request, web always routed; which components were built
  driver.py monorepo-rollback      the first shop deployment deployed again (redeploy): api answers
                                   as in the first commit again, web keeps serving; the OpenAPI
                                   document and the deployment's commit_sha are those of the first
                                   commit (a NOTE while deployments do not pin their commit yet)

The webhook secret is read from /state/github-webhook-secret and never printed.
"""

import hashlib
import hmac
import json
import os
import threading
import time
import uuid

import driver as d

REPOSITORY = os.environ.get("E2E_REPOSITORY", "https://github.com/e2e/monorepo")
INSTALLATION = 4243
SECRET_FILE = os.environ.get("E2E_WEBHOOK_SECRET_FILE", "/state/github-webhook-secret")
APPS = {"billing": "apps/billing", "shop": "apps/shop"}
# Components with containers that serve (the workflow runs per invocation).
SERVING = {"billing": ["payments"], "shop": ["web", "api"]}
BUILT = {"billing": ["payments"], "shop": ["api", "fulfil", "web"]}
SHOP = f"shop.{d.DOMAIN}"


def tenant_path(state, app, rest=""):
    return f"/tenants/{state['tenant']}/applications/{state['monorepo'][app]}{rest}"


def setup():
    state = d.load_state()
    tenant = state["tenant"]
    cookie = d.platform_session(state)
    # Converted on every run: the stand-in's app key is new when its volume is.
    view = d.platform_api(cookie, "POST", "/platform/github/conversion", body={"code": "e2emanifestcode"})
    me = d.tenant_api(state, "GET", "/me")
    org = me["organizations"][0]["organization"]["id"]
    status, _, bound = d.call("POST", f"http://127.0.0.1:8080/api/v1/organizations/{org}/github/installations",
                              {"installation_id": INSTALLATION, "code": "e2eoauthcode"}, d.TENANT_ORIGIN,
                              state["tenant_cookie"])
    if status not in (200, 201, 409):
        raise SystemExit(f"binding the installation: {status} {bound}")
    repos = d.tenant_api(state, "GET", f"/tenants/{tenant}/github/repositories")
    state.setdefault("monorepo", {})
    for name, path in APPS.items():
        if name in state["monorepo"]:
            continue
        created = d.tenant_api(state, "POST", f"/tenants/{tenant}/applications/import",
                               {"repository": REPOSITORY, "branch": "main", "path": path,
                                "installation_id": INSTALLATION, "auto_deploy": True})
        state["monorepo"][name] = created["id"]
        d.log(f"imported {name}: {created['id']} from {REPOSITORY} ({path})")
    d.save_state(state)
    return {"ok": True, "app": {k: view.get(k) for k in ("configured", "app_id", "slug")},
            "installation": INSTALLATION, "repositories": repos, "applications": state["monorepo"]}


def deployments(state, app):
    page = d.tenant_api(state, "GET", tenant_path(state, app, "/deployments?api-version=1&limit=100"))
    return page["deployments"]


def deployment(state, app, deployment_id):
    return d.tenant_api(state, "GET", tenant_path(state, app, f"/deployments/{deployment_id}?api-version=1"))


def send_push(sha, signature=None):
    secret = open(SECRET_FILE, "rb").read().strip()
    body = json.dumps({
        "ref": "refs/heads/main", "after": sha, "deleted": False, "created": False, "forced": False,
        "repository": {"full_name": REPOSITORY.split("github.com/", 1)[1], "html_url": REPOSITORY,
                       "clone_url": REPOSITORY + ".git", "default_branch": "main", "private": True},
        "installation": {"id": INSTALLATION}, "pusher": {"name": "e2e"},
        "head_commit": {"id": sha},
    }).encode()
    if signature is None:
        signature = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    import urllib.request
    import urllib.error
    req = urllib.request.Request("http://127.0.0.1:8080/api/v1/github/webhook", data=body, method="POST",
                                 headers={"content-type": "application/json", "x-github-event": "push",
                                          "x-github-delivery": str(uuid.uuid4()),
                                          "x-hub-signature-256": signature})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def ready_components(view):
    """Components with a current container in state running (as the deployment lists them)."""
    return sorted({c["component"] for c in (view.get("containers") or [])
                   if c.get("current") and c.get("state") in ("running", "ready", "healthy")})


def push_and_wait(state, label, limit=1800):
    """Sends the push event and waits for the deployments it starts; one entry per application."""
    sha = os.environ["E2E_PUSH_SHA"]
    before = {app: {x["id"] for x in deployments(state, app)} for app in APPS}
    forged = send_push(sha, signature="sha256=" + "0" * 64)
    started = time.time()
    status = send_push(sha)
    if status != 204:
        raise SystemExit(f"push event: HTTP {status}")
    new = {}
    deadline = time.time() + 120
    while time.time() < deadline and len(new) < len(APPS):
        for app in APPS:
            ids = [x["id"] for x in deployments(state, app) if x["id"] not in before[app]]
            if ids:
                new[app] = ids
        time.sleep(2)
    result = {"label": label, "sha": sha, "forged_signature": forged, "webhook": status, "apps": {}}
    for app in APPS:
        ids = new.get(app, [])
        entry = {"new_deployments": len(ids)}
        if ids:
            done = d.wait_deployment(state, state["monorepo"][app], ids[-1], limit=limit)
            view = deployment(state, app, ids[-1])
            # Let the containers report ready (the deployment may succeed with a component starting).
            for _ in range(30):
                if set(SERVING[app]) <= set(ready_components(view)):
                    break
                time.sleep(2)
                view = deployment(state, app, ids[-1])
            entry.update({
                "deployment": ids[-1], "status": done["status"], "message": done.get("message"),
                "seconds": round(time.time() - started),
                "builds": [{k: b.get(k) for k in ("component", "status", "digest", "error")}
                           for b in (view.get("builds") or [])],
                "ready": ready_components(view),
                "containers": [{k: c.get(k) for k in ("component", "state", "current", "message")}
                               for c in (view.get("containers") or [])],
            })
            if done["status"] != "succeeded":
                for b in view.get("builds") or []:
                    if b.get("status") != "succeeded":
                        d.log(f"build {app}/{b.get('component')}: {b.get('error')}\n{(b.get('log') or '')[-3000:]}")
        result["apps"][app] = entry
    state.setdefault("monorepo_deployments", {})[label] = {a: e.get("deployment") for a, e in result["apps"].items()}
    state.setdefault("monorepo_shas", {})[label] = sha
    d.save_state(state)
    result["ok"] = forged == 401 and all(
        e["new_deployments"] == 1 and e.get("status") == "succeeded"
        and sorted(b["component"] for b in e["builds"]) == BUILT[app]
        and all(b["status"] == "succeeded" for b in e["builds"])
        and set(SERVING[app]) <= set(e["ready"])
        for app, e in result["apps"].items())
    return result


def push(label):
    return push_and_wait(d.load_state(), label)


class Web:
    """Requests to web through the gateway; every answer is kept for the internal-name check."""

    def __init__(self):
        self.seen = []

    def request(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode() if body is not None else b""
        headers = {"content-type": "application/json"} if body is not None else None
        status, raw, _ = d.gateway_request(SHOP, method, path, timeout=timeout, body=data, headers=headers)
        self.seen.append(raw)
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode(errors="replace")


def check():
    state = d.load_state()
    web = Web()
    result = {}
    # 2. One order end to end.
    deadline = time.time() + 120
    while True:
        status, page = web.request("GET", "/")
        if status == 200 or time.time() > deadline:
            break
        time.sleep(2)
    status, created = web.request("POST", "/api/orders", {"item": "book"})
    order = {"created": [status, created]}
    if status == 201:
        deadline = time.time() + 300
        while time.time() < deadline:
            status, view = web.request("GET", f"/api/orders/{created['id']}")
            order["last"] = [status, view]
            if status == 200 and view.get("status") == "fulfilled":
                break
            time.sleep(3)
        order["seconds"] = round(300 - (deadline - time.time()))
    instance = None
    if isinstance(created, dict) and created.get("workflow"):
        instance = d.tenant_api(state, "GET", tenant_path(
            state, "shop", f"/environments/production/workflows/fulfil/instances/{created['workflow']}"),
            expect=(200, 404))
    order["workflow"] = instance
    last = order.get("last", [0, {}])[1]
    result["order"] = order
    result["order_ok"] = (isinstance(last, dict) and last.get("status") == "fulfilled"
                          and last.get("receipt") == f"paid-{created['id']}" and created.get("caller") == "web")

    # 3. api has no public host: only web's host is routed, internal names are not served.
    routes = [r for r in d.tenant_api(state, "GET", f"/tenants/{state['tenant']}/managed-routes")
              if r["application"] == "shop"]
    probes = {}
    for host in ("api.shop.internal", "api.production.shop.internal", "api", f"api.{d.DOMAIN}"):
        status, body, _ = d.gateway_request(host, "GET", "/version")
        probes[host] = status
    status, body = web.request("GET", "/orders")
    probes["shop/orders (api's path on web's host)"] = status
    result["api_public"] = {"routes": [{"host": r["host"], "prefix": r["prefix"], "access": r["access"]}
                                       for r in routes], "probes": probes}
    result["api_public_ok"] = ([r["host"] for r in routes] == [SHOP]
                               and all(s >= 400 for s in probes.values()))

    # 4. A caller token of billing's payments, addressed to the shop's api, is refused there.
    status, foreign = web.request("GET", "/api/probe/foreign")
    result["foreign_caller"] = [status, foreign]
    result["foreign_caller_ok"] = (status == 200 and isinstance(foreign, dict) and foreign.get("status") == 403
                                   and str(foreign.get("token_by", "")).endswith(
                                       f"/{state['monorepo']['billing']}/production/payments"))

    # 5. Nothing web answered names an internal host.
    leaks = [raw[:200].decode(errors="replace") for raw in web.seen if b".internal" in raw]
    result["internal_names"] = {"answers": len(web.seen), "leaks": leaks}
    result["internal_names_ok"] = not leaks and len(web.seen) > 3
    result["ok"] = all(result[k] for k in ("order_ok", "api_public_ok", "foreign_caller_ok", "internal_names_ok"))
    return result


def switch(label):
    """Check 6 and 7: the push of a change to api only, with requests through web all the time."""
    state = d.load_state()
    web = Web()
    stop = threading.Event()
    samples = []
    routed = []

    def load():
        while not stop.is_set():
            t = time.time()
            try:
                status, body = web.request("GET", "/api/version", timeout=30)
            except Exception as err:  # noqa: BLE001 - a broken connection is a failed request
                status, body = 0, str(err)
            samples.append((round(t, 2), status, body.get("api") if isinstance(body, dict) else str(body)[:120]))
            time.sleep(0.2)

    def watch():
        while not stop.is_set():
            try:
                routes = [r for r in d.tenant_api(state, "GET", f"/tenants/{state['tenant']}/managed-routes")
                          if r["application"] == "shop"]
                routed.append(min((r["targets"] for r in routes), default=0))
            except SystemExit as err:
                routed.append(str(err)[:120])
            time.sleep(1)

    threads = [threading.Thread(target=load, daemon=True), threading.Thread(target=watch, daemon=True)]
    for t in threads:
        t.start()
    time.sleep(5)
    pushed = push_and_wait(state, label)
    # Keep asking until the new api answers ten times in a row (at most two minutes).
    deadline = time.time() + 120
    while time.time() < deadline:
        tail = samples[-10:]
        if len(tail) == 10 and all(s[2] == "v2" for s in tail):
            break
        time.sleep(1)
    stop.set()
    for t in threads:
        t.join(timeout=40)
    failed = [s for s in samples if s[1] != 200]
    versions = []
    for s in samples:
        if not versions or versions[-1][0] != s[2]:
            versions.append([s[2], 0])
        versions[-1][1] += 1
    leaks = [raw[:200].decode(errors="replace") for raw in web.seen if b".internal" in raw]
    result = {"push": pushed, "requests": len(samples), "failed": failed[:20], "versions": versions,
              "web_routed_min": min((r for r in routed if isinstance(r, int)), default=None),
              "watch_errors": [r for r in routed if not isinstance(r, int)][:5], "leaks": leaks}

    # 7. What was built: the deployment lists a build per component; nothing says reused.
    first = state["monorepo_deployments"].get("first", {}).get("shop")
    second = pushed["apps"]["shop"].get("deployment")
    builds = {}
    if first and second:
        for name, dep in (("first", first), ("second", second)):
            builds[name] = {b["component"]: b for b in deployment(state, "shop", dep).get("builds") or []}
    reused_field = any(k in b for v in builds.values() for b in v.values() for k in ("reused", "cached", "rebuilt"))
    result["builds"] = {c: {"built": c in builds.get("second", {}),
                            "same_digest": builds.get("first", {}).get(c, {}).get("digest")
                            == builds.get("second", {}).get(c, {}).get("digest")}
                        for c in BUILT["shop"]}
    result["rebuilt_vs_reused_in_api"] = reused_field
    result["ok"] = (pushed["ok"] and not failed and len(samples) > 20 and versions and versions[-1][0] == "v2"
                    and isinstance(result["web_routed_min"], int) and result["web_routed_min"] >= 1
                    and not result["watch_errors"] and not leaks)
    return result


def rollback():
    """Check 8: the first shop deployment deployed again after the second push."""
    state = d.load_state()
    first = state["monorepo_deployments"]["first"]["shop"]
    first_sha = state["monorepo_shas"]["first"]
    web = Web()
    stop = threading.Event()
    samples = []

    def load():
        while not stop.is_set():
            try:
                status, body = web.request("GET", "/api/version", timeout=30)
            except Exception as err:  # noqa: BLE001 - a broken connection is a failed request
                status, body = 0, str(err)
            samples.append((status, body.get("api") if isinstance(body, dict) else str(body)[:120]))
            time.sleep(0.2)

    thread = threading.Thread(target=load, daemon=True)
    thread.start()
    time.sleep(3)
    started = time.time()
    view = d.tenant_api(state, "POST", tenant_path(state, "shop", f"/deployments/{first}/redeploy?api-version=1"),
                        body={})
    done = d.wait_deployment(state, state["monorepo"]["shop"], view["id"], limit=900)
    # The old api answers ten times in a row (at most two minutes).
    deadline = time.time() + 120
    while time.time() < deadline:
        tail = samples[-10:]
        if len(tail) == 10 and all(x[1] == "v1" for x in tail):
            break
        time.sleep(1)
    stop.set()
    thread.join(timeout=40)
    versions = []
    for x in samples:
        if not versions or versions[-1][0] != x[1]:
            versions.append([x[1], 0])
        versions[-1][1] += 1
    failed = [x for x in samples if x[0] != 200]
    redeployed = deployment(state, "shop", view["id"])
    # Commit pinning: the deployment's commit and the OpenAPI document of that commit.
    commit = {"field": "commit_sha" in redeployed, "redeployed": redeployed.get("commit_sha"),
              "first": deployment(state, "shop", first).get("commit_sha"), "expected": first_sha}
    try:
        document = d.tenant_api(state, "GET", tenant_path(state, "shop", "/environments/production/openapi/api"))
        openapi = (document.get("info") or {}).get("version")
    except SystemExit as err:
        openapi = f"error: {str(err)[:200]}"
    result = {"deployment": view["id"], "status": done["status"], "message": done.get("message"),
              "seconds": round(time.time() - started), "requests": len(samples), "failed": failed[:20],
              "versions": versions, "leaks": [raw[:200].decode(errors="replace") for raw in web.seen
                                              if b".internal" in raw],
              "commit": commit, "openapi_version": openapi}
    result["api_ok"] = (done["status"] == "succeeded" and bool(versions) and versions[-1][0] == "v1"
                        and not failed and not result["leaks"])
    result["commit_ok"] = commit["redeployed"] == first_sha if commit["field"] else None
    result["openapi_ok"] = openapi == "v1"
    # Until deployments pin their commit (no commit_sha), the document is that of the branch head.
    # Deployments are pinned to their commit (ADR-0054 addendum 2026-12-08): the rollback brings
    # back the first commit's code, commit and OpenAPI documents.
    result["ok"] = bool(result["api_ok"] and result["commit_ok"] and result["openapi_ok"])
    return result


def run(step, args):
    if step == "monorepo-setup":
        return setup()
    if step == "monorepo-push":
        return push(args[0] if args else "first")
    if step == "monorepo-check":
        return check()
    if step == "monorepo-switch":
        return switch(args[0] if args else "second")
    if step == "monorepo-rollback":
        return rollback()
    raise SystemExit(f"unknown step {step}")
