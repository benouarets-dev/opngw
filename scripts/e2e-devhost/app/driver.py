"""Driver of scripts/e2e-devhost.sh. Runs inside the control container's network namespace
(`docker run --network container:<control>`), so it reaches the management APIs on 127.0.0.1:8080
(tenant) and 127.0.0.1:8081 (platform) without publishing them.

  driver.py setup               first user with a software passkey (none attestation), session
  driver.py deploy              standalone PostgreSQL, applications `hello`, `sdk` and the isolate
                                `edge`, deployments
  driver.py sdk                 bindings checks through the gateway (GET /sdk) and isolation probes
  driver.py isolate             `edge`: routed through the gateway, env.db and env.files
  driver.py kvq                 `jobs` (isolate, ADR-0090): env.config (KV) and env.jobs (queue);
                                messages sent while it sleeps wake it and are consumed
  driver.py objects             `rooms` (ADR-0091): a Durable Object counter with SQLite storage and
                                alarms (also while the environment sleeps), kept across a
                                redeployment; the workflow `checkout` started, steered and
                                completed from the isolate through its workflow binding
  driver.py branches            previews with database branches (ADR-0120): `shopbranch` (SQLite,
                                `copy` and `schema`) and `pgbranch` (PostgreSQL, `copy`) get a
                                preview each; rows written in the preview leave the base alone; the
                                branches go with the preview
  driver.py matrix              the binding matrix (ADR-0121): `matrix` with Durable Object classes
                                in Go, Python, Rust and TypeScript (class hosts) and JavaScript
                                (isolate); every runtime calls every class (RPC, fetch, by name),
                                class-to-class calls across languages, storage, alarms, hibernating
                                WebSockets, PostgreSQL from the isolate, a backup and a restore
  driver.py workers-translate <name>  Workers projects (ADR-0122): /workers/<name> (read-only) is
                                translated through the dry-run endpoint; the manifest, the
                                Dockerfile and the components go to /state/workers/<name>
  driver.py workers-deploy <name>   the translated manifest deployed with the image the script built
                                from the generated Dockerfile (/state/workers/<name>/image), and its
                                answers checked through the gateway
  driver.py mail-onboard        email domain mail.<domain> (ADR-0133, purpose both, manual DNS):
                                its DNS plan as JSON for the lab resolver of step mail
  driver.py mail                the plan verified, the isolate `mailer` deployed with an email
                                binding and an email() handler (ADR-0157 §4): a mail sent with
                                env.mail.send() reaches Mailpit DKIM-signed (verified here), mail
                                sent into the gateway's SMTP listener reaches email(), which
                                replies; unknown recipients and setReject() are refused; a
                                confirmed destination gets mail to people-<run>@ forwarded (SRS)
  driver.py monorepo-…          step monorepo (ROADMAP M18 outcome), see monorepo.py
  driver.py coldstart <app> <runs>  waits for the app to sleep, times the held request, repeats
  driver.py objects-backup      `rooms` (ADR-0092): counters written, a backup requested and
                                listed, one more write after it (the restore loses it)
  driver.py objects-runner-gone the runner holding the objects removed (platform API): deployments
                                of `rooms` fail with 409 object_storage_unavailable
  driver.py objects-restore     a new runner joined: the restore moves `rooms` there; the counters
                                are those of the backup, the new runner backs them up

State (credential key, session) lives in E2E_STATE (a file in a volume the script removes).
Every step prints one JSON object on its last line.
"""

import base64
import hashlib
import json
import os
import socket
import ssl
import statistics
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DOMAIN = os.environ.get("E2E_DOMAIN", "e2e.test")
TENANT_ORIGIN = f"https://app.{DOMAIN}"
PLATFORM_ORIGIN = f"https://admin.{DOMAIN}"
STATE = os.environ.get("E2E_STATE", "/state/driver.json")
PUBLIC = os.environ.get("E2E_PUBLIC_ADDRESS", "127.0.0.1")
# The gateway's HTTPS port on the host (443 belongs to the dev servers there).
HTTPS_PORT = int(os.environ.get("E2E_HTTPS_PORT", "18443"))
EMAIL = "e2e@" + DOMAIN


def log(*args):
    print(*args, file=sys.stderr, flush=True)


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ------------------------------------------------------------------ minimal CBOR (RFC 8949)

def cbor(value):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for size, code in ((1, 24), (2, 25), (4, 26), (8, 27)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | code]) + n.to_bytes(size, "big")
        raise ValueError(n)

    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value))


# ------------------------------------------------------------------ software authenticator

def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(state):
    with open(STATE, "w") as f:
        json.dump(state, f)
    os.chmod(STATE, 0o600)


def register(options, origin):
    pk = options["publicKey"]
    rp_id = pk["rp"]["id"]
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    cred_id = os.urandom(32)
    cose = cbor({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})
    # UP | UV | BE | BS | AT
    auth_data = (hashlib.sha256(rp_id.encode()).digest() + bytes([0x01 | 0x04 | 0x08 | 0x10 | 0x40])
                 + struct.pack(">I", 0) + b"\x00" * 16 + struct.pack(">H", len(cred_id)) + cred_id + cose)
    client = json.dumps({"type": "webauthn.create", "challenge": pk["challenge"], "origin": origin,
                         "crossOrigin": False}).encode()
    attestation = cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    credential = {"id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key", "extensions": {},
                  "response": {"attestationObject": b64u(attestation), "clientDataJSON": b64u(client),
                               "transports": ["internal"]}}
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return credential, {"key": pem, "cred_id": b64u(cred_id), "rp_id": rp_id, "counter": 0}


def assert_(options, origin, cred):
    pk = options["publicKey"]
    key = serialization.load_pem_private_key(cred["key"].encode(), None)
    cred["counter"] += 1
    auth_data = (hashlib.sha256(cred["rp_id"].encode()).digest() + bytes([0x01 | 0x04 | 0x08 | 0x10])
                 + struct.pack(">I", cred["counter"]))
    client = json.dumps({"type": "webauthn.get", "challenge": pk["challenge"], "origin": origin,
                         "crossOrigin": False}).encode()
    signature = key.sign(auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    return {"id": cred["cred_id"], "rawId": cred["cred_id"], "type": "public-key", "extensions": {},
            "response": {"authenticatorData": b64u(auth_data), "clientDataJSON": b64u(client),
                         "signature": b64u(signature), "userHandle": None}}


# ------------------------------------------------------------------ HTTP

def call(method, url, body=None, origin=None, cookie=None, raw=False):
    headers = {"accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    if origin:
        headers["origin"] = origin
    if cookie:
        headers["cookie"] = cookie
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read()
            return resp.status, dict(resp.headers), (payload if raw else (json.loads(payload) if payload else None))
    except urllib.error.HTTPError as err:
        payload = err.read()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = payload.decode(errors="replace")
        return err.code, dict(err.headers), parsed


def session_cookie(headers):
    for name, value in headers.items():
        if name.lower() == "set-cookie" and value.startswith("__Host-opngw_session="):
            return value.split(";", 1)[0]
    raise SystemExit(f"no session cookie in {headers}")


def tenant_api(state, method, path, body=None, expect=(200, 201, 202, 204)):
    status, _, payload = call(method, "http://127.0.0.1:8080/api/v1" + path, body, TENANT_ORIGIN,
                              state["tenant_cookie"])
    if status not in expect:
        raise SystemExit(f"{method} {path}: {status} {payload}")
    return payload


def gateway_get(host, path, timeout=60):
    """HTTPS GET to the gateway's public port (self-signed default certificate, SNI = host)."""
    return gateway_request(host, "GET", path, timeout)


def gateway_request(host, method, path, timeout=60, body=b"", headers=None):
    """HTTPS request to the gateway's public port (no body unless given)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    with socket.create_connection((PUBLIC, HTTPS_PORT), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
            tls.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n"
                        f"{extra}Connection: close\r\n\r\n".encode() + body)
            chunks = []
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
    elapsed = time.monotonic() - started
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    if b"transfer-encoding: chunked" in head.lower():
        out, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line, 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    return status, body, elapsed


# ------------------------------------------------------------------ steps

def first_user():
    """The first user (platform setup) with a new software passkey; returns the credential."""
    token = os.environ["E2E_SETUP_TOKEN"]
    status, _, started = call("POST", "http://127.0.0.1:8081/api/v1/setup/start",
                              {"token": token, "email": EMAIL, "display_name": "E2E",
                               "organization_name": "E2E"}, PLATFORM_ORIGIN)
    if status != 200:
        raise SystemExit(f"setup/start: {status} {started}")
    credential, cred = register(started["options"], PLATFORM_ORIGIN)
    status, _, me = call("POST", "http://127.0.0.1:8081/api/v1/setup/finish",
                         {"ceremony_id": started["ceremony_id"], "credential": credential}, PLATFORM_ORIGIN)
    if status != 200:
        raise SystemExit(f"setup/finish: {status} {me}")
    return cred


def setup():
    state = load_state()
    if "cred" not in state:
        # Kept at once: the passkey is the only way in once the first user exists.
        state = {"cred": first_user()}
        save_state(state)
    cred = state["cred"]
    # The tenant surface has sessions of its own: sign in there with the same passkey.
    status, _, started = call("POST", "http://127.0.0.1:8080/api/v1/auth/login/start", {"email": EMAIL},
                              TENANT_ORIGIN)
    if status != 200 or started.get("method") != "passkey":
        raise SystemExit(f"login/start: {status} {started}")
    status, headers, me = call("POST", "http://127.0.0.1:8080/api/v1/auth/login/finish",
                               {"ceremony_id": started["ceremony_id"],
                                "credential": assert_(started["options"], TENANT_ORIGIN, cred)}, TENANT_ORIGIN)
    if status != 200:
        raise SystemExit(f"login/finish: {status} {me}")
    state["tenant_cookie"] = session_cookie(headers)
    state["tenant"] = me["organizations"][0]["tenants"][0]["tenant"]["id"]
    save_state(state)
    return {"ok": True, "tenant": state["tenant"]}


def wait_deployment(state, app_id, deployment, limit=600):
    deadline = time.time() + limit
    while time.time() < deadline:
        d = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{app_id}/deployments/{deployment}?api-version=1")
        if d["status"] in ("succeeded", "failed", "cancelled", "superseded"):
            return d
        time.sleep(2)
    raise SystemExit(f"deployment {deployment} did not finish: {d}")


def rooms_manifest(round_):
    """The isolate app with a Durable Object namespace and a workflow binding (ADR-0091); a new
    `round_` changes its isolate's variables, so the object host gets a new generation."""
    bundle = os.environ["E2E_ISOLATE_IMAGE"]
    idle = os.environ.get("E2E_IDLE", "1m")
    return f"""version: 1
name: rooms
resources:
  counters: {{ kind: durable_object, class_name: Counter, component: web }}
  flow: {{ kind: workflow, workflow: checkout }}
components:
  web:
    kind: isolate
    image: {bundle}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
    env: {{ ROUND: "{round_}" }}
    routes:
      - {{ host: rooms.{DOMAIN}, access: {{ public: true }} }}
  checkout:
    kind: workflow
    image: {bundle}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
"""


def deploy():
    state = load_state()
    tenant = state["tenant"]
    image = os.environ["E2E_APP_IMAGE"]
    bundle = os.environ["E2E_ISOLATE_IMAGE"]
    idle = os.environ.get("E2E_IDLE", "1m")
    pg = tenant_api(state, "POST", f"/tenants/{tenant}/postgres", {"name": "e2edb", "version": "18"})
    # The container state may stay empty for a standalone database; the bindings checks show
    # whether it answers.
    deadline = time.time() + 60
    while True:
        view = tenant_api(state, "GET", f"/tenants/{tenant}/postgres/{pg['id']}")
        if view.get("state") == "running" or time.time() > deadline:
            break
        time.sleep(3)
    log("standalone postgres:", json.dumps(view)[:300])
    manifests = {
        "hello": f"""version: 1
name: hello
components:
  web:
    kind: application
    image: {image}
    port: 8080
    health: {{ path: /, interval: 10s, timeout: 2s }}
    routes:
      - {{ host: hello.{DOMAIN}, access: {{ public: true }} }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
""",
        "sdk": f"""version: 1
name: sdk
resources:
  cache: {{ kind: sqlite }}
  files: {{ kind: bucket }}
  db: {{ kind: postgres, database: e2edb }}
  config: {{ kind: kv }}
  outbox: {{ kind: queue }}
components:
  web:
    kind: application
    image: {image}
    port: 8080
    health: {{ path: /, interval: 10s, timeout: 2s }}
    routes:
      - {{ host: sdk.{DOMAIN}, access: {{ public: true }} }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
""",
        "edge": f"""version: 1
name: edge
resources:
  db: {{ kind: sqlite }}
  files: {{ kind: bucket }}
components:
  web:
    kind: isolate
    image: {bundle}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
    routes:
      - {{ host: edge.{DOMAIN}, access: {{ public: true }} }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
""",
        "rooms": rooms_manifest(1),
        "jobs": f"""version: 1
name: jobs
resources:
  config: {{ kind: kv }}
  jobs: {{ kind: queue }}
components:
  web:
    kind: isolate
    image: {bundle}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
    routes:
      - {{ host: jobs.{DOMAIN}, access: {{ public: true }} }}
    triggers:
      queues:
        - {{ queue: jobs, batch_size: 5, max_wait: 1s }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
""",
    }
    result = {"postgres": view.get("state")}
    for name, manifest in manifests.items():
        created = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1", {"manifest": manifest})
        d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{created['id']}/deployments?api-version=1",
                       {"environment": "production"})
        done = wait_deployment(state, created["id"], d["id"])
        state.setdefault("apps", {})[name] = created["id"]
        result[name] = done["status"]
        if done["status"] != "succeeded":
            log(json.dumps(done)[:2000])
    save_state(state)
    result["ok"] = all(result[n] == "succeeded" for n in manifests)
    return result


def scale(state, name):
    listed = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{state['apps'][name]}/scale?api-version=1")
    return listed[0]


def wait_routed(host, limit=120):
    deadline = time.time() + limit
    while time.time() < deadline:
        try:
            status, body, _ = gateway_get(host, "/")
            if status == 200:
                return True
        except OSError:
            pass
        time.sleep(1)
    return False


def sdk():
    state = load_state()
    host = f"sdk.{DOMAIN}"
    wait_routed(host)
    status, body, elapsed = gateway_get(host, "/sdk")
    result = {"status": status, "seconds": round(elapsed, 2)}
    try:
        result.update(json.loads(body))
    except ValueError:
        result["body"] = body.decode(errors="replace")[:500]
    # Isolation from inside the environment's network: the proxy answers, platform services,
    # the gateway's bindings listener, the host and other private addresses do not.
    targets = os.environ.get("E2E_PROBE", "")
    if targets:
        status, body, _ = gateway_get(host, "/probe?t=" + targets)
        result["probe"] = json.loads(body) if status == 200 else {"status": status}
    result["scale"] = scale(state, "sdk")
    return result


def isolate():
    state = load_state()
    host = f"edge.{DOMAIN}"
    routed = wait_routed(host)
    status, body, elapsed = gateway_get(host, "/sdk")
    result = {"routed": routed, "status": status, "seconds": round(elapsed, 2)}
    try:
        result.update(json.loads(body))
    except ValueError:
        result["ok"] = False
        result["body"] = body.decode(errors="replace")[:500]
    result["scale"] = scale(state, "edge")
    return result


def delivered(state, run, count, limit=120):
    """Waits until the consumer recorded `count` messages of `run` in the KV namespace."""
    app = state["apps"]["jobs"]
    base = f"/tenants/{state['tenant']}/applications/{app}/environments/production"
    started = time.time()
    keys = []
    while time.time() - started < limit:
        page = tenant_api(state, "GET", f"{base}/kv/config/keys?prefix=delivered/{run}/&api-version=1")
        keys = [k["name"] for k in page.get("keys", [])]
        if len(keys) >= count:
            break
        time.sleep(0.1)
    return {"keys": len(keys), "seconds": round(time.time() - started, 2)}


def kvq():
    """KV and queues (ADR-0090) in the isolate `jobs`: KV through env, a producer in the isolate,
    and messages sent through the management API while the environment sleeps, which wake it."""
    state = load_state()
    host = f"jobs.{DOMAIN}"
    app = state["apps"]["jobs"]
    base = f"/tenants/{state['tenant']}/applications/{app}/environments/production"
    result = {"routed": wait_routed(host)}
    status, body, _ = gateway_get(host, "/kv")
    result["kv"] = json.loads(body) if status == 200 else {"ok": False, "status": status}
    # Producer in the isolate: sendBatch through the bindings proxy's socket.
    run = f"awake-{int(time.time())}"
    status, body, _ = gateway_request(host, "POST", f"/send?run={run}&n=3")
    result["send"] = status
    result["awake"] = delivered(state, run, 3)
    # Consumer on demand: wait until the environment sleeps, send through the API, it wakes.
    started_wait = time.time()
    while scale(state, "jobs")["state"] != "idle":
        if time.time() - started_wait > 600:
            result["ok"] = False
            result["error"] = "jobs never went idle"
            return result
        time.sleep(2)
    result["idle_wait_s"] = round(time.time() - started_wait, 1)
    before = scale(state, "jobs")
    run = f"asleep-{int(time.time())}"
    for n in (1, 2, 3):
        tenant_api(state, "POST", f"{base}/queues/jobs/messages?api-version=1",
                   {"body": {"run": run, "n": n}})
    result["asleep"] = delivered(state, run, 3)
    result["scale_before"] = {k: before.get(k) for k in ("state", "cold_starts")}
    after = scale(state, "jobs")
    result["scale_after"] = {k: after.get(k) for k in ("state", "cold_starts", "last_cold_start_ms")}
    queues = tenant_api(state, "GET", f"{base}/queues?api-version=1")
    result["queues"] = queues.get("queues")
    deliveries = tenant_api(state, "GET", f"{base}/queues/jobs/deliveries?api-version=1")
    result["deliveries"] = deliveries.get("deliveries", [])[:5]
    jobs = next((q for q in queues.get("queues", []) if q["name"] == "jobs"), {})
    result["ok"] = (result["kv"].get("ok") is True and result["send"] == 200
                    and result["awake"]["keys"] == 3 and result["asleep"]["keys"] == 3
                    and jobs.get("total") == 0
                    and all(d.get("error") is None for d in result["deliveries"]))
    return result


def rooms_get(path):
    status, body, elapsed = gateway_get(f"rooms.{DOMAIN}", path)
    try:
        value = json.loads(body)
    except ValueError:
        value = {"body": body.decode(errors="replace")[:300]}
    return status, value, elapsed


def objects():
    """Durable Objects and workflows from code (ADR-0091) in the isolate app `rooms`."""
    state = load_state()
    app = state["apps"]["rooms"]
    result = {"routed": wait_routed(f"rooms.{DOMAIN}")}
    run = str(int(time.time()))
    a, b = f"a-{run}", f"b-{run}"
    counts = [rooms_get(f"/do/inc?name={a}")[1].get("n") for _ in range(3)]
    counts.append(rooms_get(f"/do/inc?name={b}")[1].get("n"))
    timings = [round(rooms_get(f"/do/inc?name={b}")[2] * 1000) for _ in range(10)]
    result["counter"] = {"a": counts[:3], "b": counts[3], "request_ms_p50": statistics.median(timings)}
    # An alarm while awake.
    rooms_get(f"/do/arm?name={a}&ms=2000")
    deadline, fired = time.time() + 60, None
    while time.time() < deadline:
        _, fired, _ = rooms_get(f"/do/state?name={a}")
        if fired.get("alarms") == 1:
            break
        time.sleep(1)
    result["alarm_awake"] = {"alarms": fired.get("alarms"), "after_s": round(60 - (deadline - time.time()), 1)}
    # A new version: the object host's next generation starts after the old one stopped; the
    # storage stays.
    tenant_api(state, "PUT", f"/tenants/{state['tenant']}/applications/{app}?api-version=1",
               {"manifest": rooms_manifest(2)})
    d = tenant_api(state, "POST", f"/tenants/{state['tenant']}/applications/{app}/deployments?api-version=1",
                   {"environment": "production"})
    done = wait_deployment(state, app, d["id"])
    result["redeploy"] = done["status"]
    deadline, after = time.time() + 60, {}
    while time.time() < deadline:
        status, after, _ = rooms_get(f"/do/inc?name={a}")
        if status == 200 and "n" in after:
            break
        time.sleep(0.5)
    result["after_redeploy"] = after.get("n")
    result["redeploy_unavailable_s"] = round(60 - (deadline - time.time()), 2)
    # An alarm due while the environment sleeps fires in the warm host, without a request.
    status, armed, _ = rooms_get(f"/do/arm?name={b}&ms={(int(os.environ.get('E2E_IDLE_S', '60')) + 120) * 1000}")
    started_wait = time.time()
    while scale(state, "rooms")["state"] != "idle":
        if time.time() - started_wait > 600:
            result["ok"] = False
            result["error"] = "rooms never went idle"
            return result
        time.sleep(2)
    slept_at = time.time()
    alarm_at = armed.get("at") or 0
    while time.time() * 1000 < alarm_at + 5000:
        time.sleep(2)
    asleep = scale(state, "rooms")
    _, b_state, _ = rooms_get(f"/do/state?name={b}")
    result["alarm_asleep"] = {
        "state_before_request": asleep.get("state"),
        "alarms": b_state.get("alarms"),
        "fired_while_asleep": bool(b_state.get("last_alarm")) and b_state["last_alarm"] / 1000 < time.time() - 1
                              and b_state["last_alarm"] / 1000 > slept_at,
        "late_ms": (b_state.get("last_alarm") or 0) - alarm_at,
    }
    # Workflows from code.
    wid = f"order-{run}"
    flow = {"created": rooms_get(f"/wf/create?id={wid}")[1]}
    flow["duplicate"] = rooms_get(f"/wf/create?id={wid}")[1].get("error")
    deadline = time.time() + 120
    while time.time() < deadline:
        flow["waiting"] = rooms_get(f"/wf/status?id={wid}")[1]
        if flow["waiting"].get("status") == "waiting":
            break
        time.sleep(1)
    flow["paused"] = rooms_get(f"/wf/pause?id={wid}")[1].get("status")
    flow["resumed"] = rooms_get(f"/wf/resume?id={wid}")[1].get("status")
    started = time.time()
    rooms_get(f"/wf/event?id={wid}&by=ann")
    while time.time() - started < 120:
        flow["done"] = rooms_get(f"/wf/status?id={wid}")[1]
        if flow["done"].get("status") in ("complete", "errored"):
            break
        time.sleep(0.5)
    flow["event_to_complete_s"] = round(time.time() - started, 2)
    flow["missing"] = rooms_get("/wf/status?id=nope")[1].get("error")
    instance = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{app}/environments/production"
                          f"/workflows/checkout/instances/{wid}?api-version=1")
    flow["management"] = {"name": instance.get("name"), "state": instance.get("state"),
                          "steps": [s["name"] for s in instance.get("steps", [])]}
    result["workflow"] = flow
    result["scale"] = {k: scale(state, "rooms").get(k) for k in ("state", "cold_starts")}
    result["ok"] = (counts == [1, 2, 3, 1] and result["alarm_awake"]["alarms"] == 1
                    and result["redeploy"] == "succeeded" and result["after_redeploy"] == 4
                    and result["alarm_asleep"]["alarms"] == 1 and result["alarm_asleep"]["fired_while_asleep"]
                    and flow["created"].get("status") in ("queued", "running")
                    and flow["duplicate"] == "InstanceExistsError"
                    and flow["paused"] in ("paused", "waitingForPause") and flow["resumed"] == "waiting"
                    and flow["done"].get("status") == "complete"
                    and flow["done"].get("output", {}).get("by") == "ann"
                    and flow["done"]["output"].get("instance") == wid
                    and flow["missing"] == "InstanceNotFoundError"
                    and flow["management"]["name"] == wid)
    return result


def platform_session(state):
    """A session on the platform surface with the passkey (the nodes API lives there)."""
    cred = state["cred"]
    status, _, started = call("POST", "http://127.0.0.1:8081/api/v1/auth/login/start", {"email": EMAIL},
                              PLATFORM_ORIGIN)
    if status != 200 or started.get("method") != "passkey":
        raise SystemExit(f"platform login/start: {status} {started}")
    status, headers, me = call("POST", "http://127.0.0.1:8081/api/v1/auth/login/finish",
                               {"ceremony_id": started["ceremony_id"],
                                "credential": assert_(started["options"], PLATFORM_ORIGIN, cred)},
                               PLATFORM_ORIGIN)
    save_state(state)
    if status != 200:
        raise SystemExit(f"platform login/finish: {status} {me}")
    return session_cookie(headers)


def platform_api(cookie, method, path, expect=(200, 201, 202, 204), body=None):
    status, _, payload = call(method, "http://127.0.0.1:8081/api/v1" + path, body, PLATFORM_ORIGIN, cookie)
    if status not in expect:
        raise SystemExit(f"{method} {path}: {status} {payload}")
    return payload


def objects_path(state):
    app = state["apps"]["rooms"]
    return f"/tenants/{state['tenant']}/applications/{app}/environments/production/objects"


def objects_backup():
    """Durable Object backups (ADR-0092): counters, a backup on request, a write after it."""
    state = load_state()
    base = objects_path(state)
    result = {"routed": wait_routed(f"rooms.{DOMAIN}")}
    run = str(int(time.time()))
    a, b = f"keep-{run}", f"also-{run}"
    counts = [rooms_get(f"/do/inc?name={a}")[1].get("n") for _ in range(3)]
    counts.append(rooms_get(f"/do/inc?name={b}")[1].get("n"))
    result["counts"] = counts
    before = tenant_api(state, "GET", f"{base}?api-version=1")
    result["storage_before"] = before
    asked = tenant_api(state, "POST", f"{base}/backups?api-version=1")
    started, found = time.time(), None
    while time.time() - started < 120:
        page = tenant_api(state, "GET", f"{base}/backups?api-version=1&limit=20")
        found = next((x for x in page["backups"] if x.get("request") == asked["id"]), None)
        if found:
            break
        time.sleep(0.5)
    result["request_to_listed_s"] = round(time.time() - started, 2)
    result["backup"] = found
    result["listed"] = len(page["backups"])
    # Written after the backup: a restore of it loses this.
    result["after_backup"] = rooms_get(f"/do/inc?name={a}")[1].get("n")
    state["restore_check"] = {"a": a, "b": b, "backup": found and found["id"],
                              "runner": before["runner"]["id"]}
    save_state(state)
    result["ok"] = (counts == [1, 2, 3, 1] and found is not None and found["files"] >= 3
                    and before["runner"]["available"] is True and result["after_backup"] == 4)
    return result


def wait_counter(name, limit=120):
    """The counter of object `name` once `rooms` answers again (its object host restarts)."""
    deadline, answer = time.time() + limit, {}
    while time.time() < deadline:
        status, answer, _ = rooms_get(f"/do/state?name={name}")
        if status == 200 and "n" in answer:
            return answer["n"]
        time.sleep(0.5)
    return None


def restore_outcome(base, limit=60):
    """The environment's last restore once the runner reported it (state not pending)."""
    state = load_state()
    deadline, restore = time.time() + limit, {}
    while time.time() < deadline:
        restore = tenant_api(state, "GET", f"{base}?api-version=1").get("restore") or {}
        if restore.get("state") not in (None, "pending"):
            break
        time.sleep(0.5)
    return restore


def objects_restore_here():
    """A restore on the runner that holds the objects (ADR-0092 addendum): in place, the counters
    go back to the backup's and the status reports the restore applied."""
    state = load_state()
    check = state["restore_check"]
    base = objects_path(state)
    app = state["apps"]["rooms"]
    result = {"a_before": rooms_get(f"/do/state?name={check['a']}")[1].get("n")}
    started = time.time()
    d = tenant_api(state, "POST", f"{base}/restore?api-version=1", {"backup": check["backup"]})
    done = wait_deployment(state, app, d["id"])
    result["deployment"] = done["status"]
    result["message"] = done.get("message")
    result["request_to_deployed_s"] = round(time.time() - started, 1)
    result["a"] = wait_counter(check["a"])
    result["request_to_first_answer_s"] = round(time.time() - started, 1)
    result["b"] = rooms_get(f"/do/state?name={check['b']}")[1].get("n")
    restore = restore_outcome(base)
    result["request_to_applied_s"] = round(time.time() - started, 1)
    result["restore"] = restore
    # A write after the restore goes on from the backup's value.
    result["a_inc"] = rooms_get(f"/do/inc?name={check['a']}")[1].get("n")
    result["ok"] = (done["status"] == "succeeded" and result["a"] == 3 and result["b"] == 1
                    and restore.get("state") == "applied" and restore.get("backup") == check["backup"]
                    and restore.get("finished_at") is not None and result["a_inc"] == 4)
    return result


def objects_restore_fails():
    """A restore the runner cannot apply (the backup bucket is unreachable): the deployment fails
    at once with the runner's reason, the status shows the restore failed, and `rooms` serves the
    data it had again (ADR-0092 addendum)."""
    state = load_state()
    check = state["restore_check"]
    base = objects_path(state)
    app = state["apps"]["rooms"]
    result = {"a_before": rooms_get(f"/do/state?name={check['a']}")[1].get("n")}
    started = time.time()
    d = tenant_api(state, "POST", f"{base}/restore?api-version=1", {"backup": check["backup"]})
    done = wait_deployment(state, app, d["id"])
    result["deployment"] = done["status"]
    result["message"] = done.get("message")
    result["request_to_failed_s"] = round(time.time() - started, 1)
    restore = restore_outcome(base, limit=10)
    result["restore"] = restore
    result["a"] = wait_counter(check["a"])
    result["request_to_first_answer_s"] = round(time.time() - started, 1)
    result["ok"] = (done["status"] == "failed"
                    and "restore of Durable Objects failed on the runner" in (done.get("message") or "")
                    and result["request_to_failed_s"] < 120
                    and restore.get("state") == "failed" and bool(restore.get("error"))
                    and result["a"] == result["a_before"])
    return result


def replicas_key():
    """A one-use setup key for a second database node (ADR-0125); prints only the secret."""
    state = load_state()
    cookie = platform_session(state)
    created = platform_api(cookie, "POST", "/setup-keys",
                           body={"name": "e2e-database-2", "role": "database", "ttl_hours": 1, "max_uses": 1})
    return created["secret"]


def db_query(node, database, token, body, session=None):
    """The query API of a database node in the installation's network."""
    headers = {"authorization": f"Bearer {token}", "content-type": "application/json"}
    if session:
        headers["x-opngw-session"] = session
    req = urllib.request.Request(f"http://{node}:9100/v1/databases/{database}/query",
                                 data=json.dumps(body).encode(), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")
    except OSError as err:
        return 0, str(err)


def db_get(node, path, token):
    req = urllib.request.Request(f"http://{node}:9100{path}", headers={"authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")
    except OSError as err:
        return 0, str(err)


def replicas():
    """SQLite read replicas (ADR-0125): `database` keeps the primary, the second node `database2`
    a replica; a write on the primary, a session read at its bookmark on the replica, a write
    forwarded by the replica's node, and the replica's lag."""
    state = load_state()
    cookie = platform_session(state)
    result = {}
    deadline, second = time.time() + 120, None
    while time.time() < deadline:
        nodes = platform_api(cookie, "GET", "/nodes")
        second = next((n for n in nodes if n["role"] == "database" and n["name"].startswith("database-2")
                       and n["approved"] and n.get("software_version")), None)
        if second:
            break
        time.sleep(2)
    if not second:
        return {"ok": False, "error": "the second database node did not join"}
    result["second_node"] = {"id": second["id"], "version": second["software_version"]}
    base = f"/tenants/{state['tenant']}/databases"
    db = tenant_api(state, "POST", base, {"name": f"replicas-{int(time.time())}",
                                          "read_replication": {"mode": "auto"}})
    state["replicas_database"] = db["id"]
    save_state(state)
    token = tenant_api(state, "POST", f"{base}/{db['id']}/tokens", {"name": "e2e"})["token_secret"]
    result["database"] = db["id"]
    result["mode"] = db["read_replication"]["mode"]

    # The primary has the database once the node received the state.
    deadline, status, written = time.time() + 60, 0, None
    while time.time() < deadline:
        status, written = db_query("database", db["id"], token, {"batch": [
            {"sql": "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)"},
            {"sql": "INSERT INTO notes (body) VALUES (?1)", "params": ["written on the primary"]},
        ]})
        if status == 200:
            break
        time.sleep(1)
    if status != 200:
        return {"ok": False, "error": f"write on the primary: {status} {written}", **result}
    bookmark = written["bookmark"]
    result["write"] = {"bookmark": bookmark, "served_by_primary": written["results"][1]["meta"]["served_by_primary"]}

    # The replica takes its snapshot, then answers the session at the bookmark itself.
    started, deadline, read = time.time(), time.time() + 120, None
    while time.time() < deadline:
        status, read = db_query("database2", db["id"], token, {"sql": "SELECT body FROM notes"}, bookmark)
        if status == 200 and read["results"][0]["meta"]["served_by_primary"] is False:
            break
        time.sleep(0.5)
    result["replica_read"] = {"status": status, "rows": read["results"][0]["rows"] if status == 200 else read,
                              "served_by_primary": read["results"][0]["meta"]["served_by_primary"]
                              if status == 200 else None,
                              "bookmark": read.get("bookmark") if status == 200 else None,
                              "first_replica_answer_s": round(time.time() - started, 1)}

    # A write sent to the replica's node runs on the primary; the session reads it right after.
    status, forwarded = db_query("database2", db["id"], token,
                                 {"sql": "INSERT INTO notes (body) VALUES (?1)", "params": ["sent to the replica"]},
                                 result["replica_read"]["bookmark"])
    after = forwarded["bookmark"] if status == 200 else None
    status, again = db_query("database2", db["id"], token, {"sql": "SELECT count(*) FROM notes"}, after)
    result["forwarded"] = {"write_served_by_primary": forwarded["results"][0]["meta"]["served_by_primary"]
                           if isinstance(forwarded, dict) else forwarded,
                           "count": again["results"][0]["rows"][0][0] if status == 200 else again,
                           "read_served_by_primary": again["results"][0]["meta"]["served_by_primary"]
                           if status == 200 else None}

    # Lag under a burst of commits, then in sync.
    for i in range(200):
        db_query("database", db["id"], token, {"sql": "INSERT INTO notes (body) VALUES (?1)", "params": [f"burst {i}"]})
    _, burst = db_get("database2", f"/v1/databases/{db['id']}/replication", token)
    deadline, lag = time.time() + 30, None
    while time.time() < deadline:
        _, lag = db_get("database2", f"/v1/databases/{db['id']}/replication", token)
        if isinstance(lag, dict) and lag.get("lag_commits") == 0 and lag.get("lag_ms") == 0:
            break
        time.sleep(0.2)
    _, primary = db_get("database", f"/v1/databases/{db['id']}/replication", token)
    result["lag"] = {"after_burst": burst, "settled": lag, "primary": primary}
    status, without = db_query("database2", db["id"], token, {"sql": "SELECT count(*) FROM notes"})
    result["without_session_served_by_primary"] = (without["results"][0]["meta"]["served_by_primary"]
                                                   if status == 200 else without)
    result["ok"] = (result["mode"] == "auto"
                    and result["write"]["served_by_primary"] is True
                    and result["replica_read"]["served_by_primary"] is False
                    and result["replica_read"]["rows"] == [["written on the primary"]]
                    and result["forwarded"]["write_served_by_primary"] is True
                    and result["forwarded"]["count"] == 2
                    and result["forwarded"]["read_served_by_primary"] is False
                    and isinstance(lag, dict) and lag.get("role") == "replica" and lag.get("lag_commits") == 0
                    and isinstance(primary, dict) and primary.get("role") == "primary"
                    and lag.get("bookmark") == primary.get("bookmark")
                    and result["without_session_served_by_primary"] is True)
    return result


def replicas_cleanup():
    """Removes the second database node and the test database again."""
    state = load_state()
    cookie = platform_session(state)
    removed = []
    for n in platform_api(cookie, "GET", "/nodes"):
        if n["role"] == "database" and n["name"].startswith("database-2"):
            platform_api(cookie, "DELETE", f"/nodes/{n['id']}")
            removed.append(n["id"])
    if state.get("replicas_database"):
        tenant_api(state, "DELETE", f"/tenants/{state['tenant']}/databases/{state['replicas_database']}",
                   expect=(204, 404))
    return {"ok": True, "removed_nodes": removed}


def objects_runner_gone():
    """The runner that holds the objects is removed: deployments of `rooms` are refused."""
    state = load_state()
    check = state["restore_check"]
    cookie = platform_session(state)
    platform_api(cookie, "DELETE", f"/nodes/{check['runner']}")
    app = state["apps"]["rooms"]
    status, _, refused = call("POST", f"http://127.0.0.1:8080/api/v1/tenants/{state['tenant']}/applications/{app}"
                              "/deployments?api-version=1", {"environment": "production"}, TENANT_ORIGIN,
                              state["tenant_cookie"])
    storage = tenant_api(state, "GET", f"{objects_path(state)}?api-version=1")
    result = {"removed": check["runner"], "deploy": status,
              "error": refused.get("error") if isinstance(refused, dict) else refused,
              "available": storage["runner"]["available"]}
    result["ok"] = (status == 409 and result["error"] == "object_storage_unavailable"
                    and result["available"] is False)
    return result


def objects_restore():
    """A new runner joined: the restore moves `rooms` there with the backup's counters."""
    state = load_state()
    check = state["restore_check"]
    base = objects_path(state)
    cookie = platform_session(state)
    deadline, fresh = time.time() + 180, None
    while time.time() < deadline:
        nodes = platform_api(cookie, "GET", "/nodes")
        fresh = next((n for n in nodes if n["role"] == "runner" and n["approved"] and n["id"] != check["runner"]
                      and n.get("software_version")), None)
        if fresh:
            break
        time.sleep(2)
    if not fresh:
        return {"ok": False, "error": "no new runner joined"}
    result = {"new_runner": fresh["id"]}
    app = state["apps"]["rooms"]
    started = time.time()
    # The backup by id: a scheduled one may have been taken since (with later writes).
    d = tenant_api(state, "POST", f"{base}/restore?api-version=1", {"backup": check["backup"]})
    done = wait_deployment(state, app, d["id"])
    result["deployment"] = done["status"]
    result["request_to_deployed_s"] = round(time.time() - started, 1)
    result["a"] = wait_counter(check["a"])
    result["request_to_first_answer_s"] = round(time.time() - started, 1)
    result["b"] = rooms_get(f"/do/state?name={check['b']}")[1].get("n")
    result["a_inc"] = rooms_get(f"/do/inc?name={check['a']}")[1].get("n")
    restore = restore_outcome(base)
    storage = tenant_api(state, "GET", f"{base}?api-version=1")
    result["storage"] = {"runner": storage["runner"], "restore": restore}
    # The new runner backs the environment up from now on (due at once after the move).
    deadline, own = time.time() + 120, None
    while time.time() < deadline:
        page = tenant_api(state, "GET", f"{base}/backups?api-version=1&limit=20")
        own = next((x for x in page["backups"] if x["runner"] == fresh["id"]), None)
        if own:
            break
        time.sleep(1)
    result["new_runner_backup"] = own
    result["ok"] = (done["status"] == "succeeded" and result["a"] == 3 and result["b"] == 1
                    and result["a_inc"] == 4 and storage["runner"]["id"] == fresh["id"]
                    and storage["runner"]["available"] is True
                    and restore.get("backup") == check["backup"] and restore.get("state") == "applied"
                    and own is not None)
    return result


def coldstart(name, runs):
    """Each run: wait until the app is idle, then time one request through the gateway."""
    state = load_state()
    host = f"{name}.{DOMAIN}"
    if not wait_routed(host):
        raise SystemExit(f"{name} is not routed")
    samples, recorded, waits = [], [], []
    for run in range(runs):
        started_wait = time.time()
        while scale(state, name)["state"] != "idle":
            if time.time() - started_wait > 600:
                raise SystemExit(f"{name} never went idle")
            time.sleep(2)
        waits.append(round(time.time() - started_wait, 1))
        before = scale(state, name)
        status, body, elapsed = gateway_get(host, f"/run-{run}")
        boot = json.loads(body).get("boot") if status == 200 else None
        after = scale(state, name)
        deadline = time.time() + 30
        while after["state"] != "running" and time.time() < deadline:
            time.sleep(0.5)
            after = scale(state, name)
        samples.append(round(elapsed * 1000))
        recorded.append(after.get("last_cold_start_ms"))
        log(f"run {run}: status {status} {elapsed * 1000:.0f} ms (control: {after.get('last_cold_start_ms')} ms,"
            f" cold starts {before.get('cold_starts')} -> {after.get('cold_starts')}, boot {boot})")
        if status != 200:
            return {"ok": False, "run": run, "status": status, "body": body.decode(errors="replace")[:500]}

    def pct(values, p):
        ordered = sorted(values)
        return ordered[min(len(ordered) - 1, max(0, round(p / 100 * len(ordered) + 0.5) - 1))]

    return {"ok": True, "runs": runs, "client_ms": samples, "control_ms": recorded,
            "client_p50_ms": statistics.median(samples), "client_p95_ms": pct(samples, 95),
            "control_p50_ms": statistics.median([r for r in recorded if r is not None] or [0]),
            "control_p95_ms": pct([r for r in recorded if r is not None] or [0], 95),
            "idle_wait_s": waits, "scale": scale(state, name)}



def preview_view(state, app_id, environment):
    listed = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{app_id}/environments?api-version=1")
    return next((e for e in listed if e["name"] == environment), None)


def sqlite_query(state, database, sql, write=False):
    return tenant_api(state, "POST", f"/tenants/{state['tenant']}/databases/{database}/editor/query?api-version=1",
                      {"sql": sql, "write": write})


def pg_query(state, instance, sql, write=False):
    return tenant_api(state, "POST", f"/tenants/{state['tenant']}/postgres/{instance}/editor/query?api-version=1",
                      {"sql": sql, "write": write, "role": "owner"})


def database_ids(state, query):
    page = tenant_api(state, "GET", f"/tenants/{state['tenant']}/databases?q={query}&limit=100&api-version=1")
    return {d["name"]: d["id"] for d in page["databases"]}


def open_preview(state, app_id, number):
    """Opens a preview by hand and times its deployment (branches first, then the rollout)."""
    started = time.time()
    d = tenant_api(state, "PUT", f"/tenants/{state['tenant']}/applications/{app_id}/previews/{number}?api-version=1",
                   {"branch": "feature", "title": "e2e branch"})
    done = wait_deployment(state, app_id, d["id"])
    return d["environment"], done, round(time.time() - started, 1)


def close_preview(state, app_id, number, environment, limit=180):
    """Removes a preview and waits until its environment is gone; returns the seconds it took."""
    started = time.time()
    tenant_api(state, "DELETE", f"/tenants/{state['tenant']}/applications/{app_id}/previews/{number}?api-version=1")
    while time.time() < started + limit:
        if preview_view(state, app_id, environment) is None:
            return round(time.time() - started, 1)
        time.sleep(2)
    raise SystemExit(f"preview {environment} still listed after {limit} s")


def branches():
    state = load_state()
    tenant = state["tenant"]
    image = os.environ["E2E_APP_IMAGE"]
    result = {}
    manifests = {
        "shopbranch": f"""version: 1
name: shopbranch
resources:
  cache: {{ kind: sqlite, branch: copy }}
  notes: {{ kind: sqlite }}
components:
  web:
    kind: worker
    image: {image}
environments:
  production: {{}}
  preview:
    pull_requests: true
""",
        "pgbranch": f"""version: 1
name: pgbranch
resources:
  db: {{ kind: postgres, branch: copy }}
components:
  web:
    kind: worker
    image: {image}
    depends_on: [db]
environments:
  production: {{}}
  preview:
    pull_requests: true
""",
    }
    apps = {}
    for name, manifest in manifests.items():
        created = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1", {"manifest": manifest})
        d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{created['id']}/deployments?api-version=1",
                       {"environment": "production"})
        done = wait_deployment(state, created["id"], d["id"])
        if done["status"] != "succeeded":
            log(json.dumps(done)[:2000])
            return {"ok": False, name: done["status"]}
        apps[name] = created["id"]
    state.setdefault("apps", {}).update(apps)
    save_state(state)

    # SQLite: rows in the base, a preview, its branches.
    base = database_ids(state, "shopbranch-production")
    cache, notes = base["shopbranch-production-cache"], base["shopbranch-production-notes"]
    sqlite_query(state, cache, "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL)", True)
    sqlite_query(state, cache, "INSERT INTO users (email) VALUES ('a@example.com'), ('b@example.com')", True)
    sqlite_query(state, notes, "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)", True)
    sqlite_query(state, notes, "CREATE INDEX notes_body ON notes (body)", True)
    sqlite_query(state, notes, "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT)", True)
    sqlite_query(state, notes, "INSERT INTO notes (body) VALUES ('personal data')", True)
    sqlite_query(state, notes, "INSERT INTO d1_migrations (name) VALUES ('0001_notes.sql')", True)
    environment, done, seconds = open_preview(state, apps["shopbranch"], 7)
    view = preview_view(state, apps["shopbranch"], environment)
    result["sqlite_preview"] = {"status": done["status"], "seconds": seconds, "message": done.get("message"),
                                "databases": view["databases"] if view else None}
    if done["status"] != "succeeded":
        return {"ok": False, **result}
    branch = database_ids(state, environment)
    branch_cache = next(i for n, i in branch.items() if n.endswith("-cache"))
    branch_notes = next(i for n, i in branch.items() if n.endswith("-notes"))
    users = lambda db: sqlite_query(state, db, "SELECT email FROM users ORDER BY id")["rows"]  # noqa: E731
    copied = users(branch_cache) == users(cache)
    schema_rows = sqlite_query(state, branch_notes, "SELECT count(*) FROM notes")["rows"]
    history = sqlite_query(state, branch_notes, "SELECT name FROM d1_migrations")["rows"]
    sqlite_query(state, branch_cache, "INSERT INTO users (email) VALUES ('preview@example.com')", True)
    sqlite_query(state, branch_cache, "DELETE FROM users WHERE id = 1", True)
    base_after = users(cache)
    result["sqlite"] = {
        "copied": copied, "schema_rows": schema_rows, "history": history,
        "branch_after_write": users(branch_cache), "base_after_write": base_after,
        "branch_ids": [branch_cache, branch_notes],
    }
    closed = close_preview(state, apps["shopbranch"], 7, environment)
    left = database_ids(state, environment)
    result["sqlite_removed"] = {"seconds": closed, "databases_left": left,
                                "base_still": sorted(database_ids(state, "shopbranch-production"))}

    # PostgreSQL: rows in the base instance, a preview, its branch through pg_dump/pg_restore.
    instances = tenant_api(state, "GET", f"/tenants/{tenant}/postgres?q=pgbranch&limit=100&api-version=1")
    production = next(i["id"] for i in instances["instances"] if i.get("environment") == "production")
    pg_query(state, production, "CREATE TABLE items (id serial PRIMARY KEY, name text NOT NULL)", True)
    pg_query(state, production, "INSERT INTO items (name) SELECT 'item ' || n FROM generate_series(1, 1000) n", True)
    environment, done, seconds = open_preview(state, apps["pgbranch"], 3)
    view = preview_view(state, apps["pgbranch"], environment)
    result["pg_preview"] = {"status": done["status"], "seconds": seconds, "message": done.get("message"),
                            "databases": view["databases"] if view else None}
    if done["status"] != "succeeded":
        return {"ok": False, **result}
    instances = tenant_api(state, "GET", f"/tenants/{tenant}/postgres?q=pgbranch&limit=100&api-version=1")
    preview = next(i["id"] for i in instances["instances"] if i.get("environment") == environment)
    count = lambda instance: pg_query(state, instance, "SELECT count(*), max(name) FROM items")["rows"]  # noqa: E731
    pg_copied = count(preview) == count(production)
    pg_query(state, preview, "DELETE FROM items WHERE id <= 500", True)
    pg_query(state, preview, "INSERT INTO items (name) VALUES ('preview only')", True)
    result["pg"] = {"copied": pg_copied, "branch_after_write": count(preview),
                    "base_after_write": count(production), "instance": preview}
    closed = close_preview(state, apps["pgbranch"], 3, environment)
    instances = tenant_api(state, "GET", f"/tenants/{tenant}/postgres?q=pgbranch&limit=100&api-version=1")
    result["pg_removed"] = {"seconds": closed,
                            "instances_left": [i["id"] for i in instances["instances"]],
                            "base_after_removal": count(production)}
    result["ok"] = (
        copied and schema_rows in ([[0]], [["0"]]) and len(history) == 1
        and base_after == users(cache) and len(base_after) == 2
        and not left and pg_copied
        and str(result["pg"]["base_after_write"][0][0]) == "1000"
        and str(result["pg"]["branch_after_write"][0][0]) == "501"
        and preview not in result["pg_removed"]["instances_left"]
        and str(result["pg_removed"]["base_after_removal"][0][0]) == "1000"
    )
    return result

def put_object(state, bucket, key, data):
    """Stores an object through the bucket browser's API (the tenant's console key)."""
    url = (f"http://127.0.0.1:8080/api/v1/tenants/{state['tenant']}/storage/buckets/{bucket}"
           f"/object?key={urllib.parse.quote(key)}&api-version=1")
    req = urllib.request.Request(url, data=data, method="PUT", headers={
        "content-type": "application/octet-stream", "origin": TENANT_ORIGIN,
        "cookie": state["tenant_cookie"], "accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status


def bucket_keys(state, bucket):
    status, _, page = call("GET", f"http://127.0.0.1:8080/api/v1/tenants/{state['tenant']}/storage/"
                           f"buckets/{bucket}/objects?prefix=docs/&limit=1000&api-version=1",
                           None, TENANT_ORIGIN, state["tenant_cookie"])
    if status == 404:
        return None
    return sorted(o["key"] for o in page["objects"])


def previews():
    """A preview of an application with buckets, a sign-in resource and a volume (ADR-0120
    addendum): its own buckets (one copied, one empty) and keys, its own user directory with a
    client for its hosts; writes in the preview leave the base alone; removal leaves nothing."""
    state = load_state()
    tenant = state["tenant"]
    image = os.environ["E2E_APP_IMAGE"]
    result = {}
    manifest = f"""version: 1
name: filesauth
resources:
  files: {{ kind: bucket, branch: copy }}
  uploads: {{ kind: bucket }}
  auth: {{ kind: oidc, directory: Files, domain: id.{DOMAIN} }}
components:
  web:
    kind: application
    image: {image}
    port: 8080
    health: {{ path: /, interval: 10s, timeout: 2s }}
    volumes: [{{ name: data, path: /data }}]
    routes:
      - {{ host: files.{DOMAIN}, access: {{ public: true }} }}
environments:
  production: {{}}
  preview:
    pull_requests: true
"""
    created = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1", {"manifest": manifest})
    app_id = created["id"]
    d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{app_id}/deployments?api-version=1",
                   {"environment": "production"})
    done = wait_deployment(state, app_id, d["id"])
    if done["status"] != "succeeded":
        return {"ok": False, "production": done}
    state.setdefault("apps", {})["filesauth"] = app_id
    save_state(state)

    def buckets(query):
        page = tenant_api(state, "GET", f"/tenants/{tenant}/storage/buckets?q={query}&limit=100&api-version=1")
        return sorted(b["name"] for b in page["buckets"])

    def keys(query):
        page = tenant_api(state, "GET", f"/tenants/{tenant}/storage/keys?q={query}&limit=100&api-version=1")
        return sorted(k["name"] for k in page["keys"])

    def realms():
        return tenant_api(state, "GET", f"/tenants/{tenant}/realms?api-version=1")

    base_files = next(b for b in buckets("filesauth-production") if b.endswith("-files"))
    contents = {f"docs/{n}.txt": f"document {n} ".encode() * 1000 for n in range(1, 26)}
    for key, data in contents.items():
        put_object(state, base_files, key, data)
    base_keys = bucket_keys(state, base_files)
    result["base"] = {"bucket": base_files, "objects": len(base_keys),
                      "bytes": sum(len(v) for v in contents.values()),
                      "realms": [r["name"] for r in realms()]}

    environment, done, seconds = open_preview(state, app_id, 11)
    view = preview_view(state, app_id, environment)
    result["preview"] = {"status": done["status"], "seconds": seconds, "message": done.get("message"),
                         "resources": view["resources"] if view else None}
    if done["status"] != "succeeded":
        return {"ok": False, **result}
    resources = {r["resource"]: r for r in view["resources"]}
    preview_files = resources["files"]["target"]
    preview_uploads = next(b for b in buckets(environment) if b.endswith("-uploads"))
    copied = bucket_keys(state, preview_files)
    put_object(state, preview_files, "docs/preview-only.txt", b"written in the preview")
    put_object(state, preview_uploads, "docs/upload.txt", b"an upload in the preview")
    own = next((r for r in realms() if r["name"] == f"Files-filesauth-pr-11"), None)
    clients = tenant_api(state, "GET", f"/tenants/{tenant}/realms/{own['id']}/clients?api-version=1") if own else []
    base_realm = next(r for r in realms() if r["name"] == "Files")
    base_clients = tenant_api(state, "GET", f"/tenants/{tenant}/realms/{base_realm['id']}/clients?api-version=1")
    result["isolation"] = {
        "files_mode": resources["files"]["mode"], "files_bytes": resources["files"]["bytes"],
        "uploads_mode": resources["uploads"]["mode"], "auth_mode": resources["auth"]["mode"],
        "copied_equal": copied == base_keys, "copied": len(copied or []),
        "base_after_preview_writes": len(bucket_keys(state, base_files)),
        "preview_buckets": buckets(environment), "preview_keys": keys(environment),
        "own_directory": own and {"name": own["name"], "domain": own["domain"]},
        "own_client_redirects": [c["redirect_uris"] for c in clients],
        "base_client_redirects": [c["redirect_uris"] for c in base_clients],
    }
    closed = close_preview(state, app_id, 11, environment)
    result["removed"] = {
        "seconds": closed,
        "preview_buckets_left": buckets(environment),
        "preview_keys_left": keys(environment),
        "preview_bucket_answers": bucket_keys(state, preview_files),
        "realms_left": sorted(r["name"] for r in realms()),
        "base_objects": len(bucket_keys(state, base_files) or []),
        "base_clients": len(tenant_api(state, "GET", f"/tenants/{tenant}/realms/{base_realm['id']}/clients?api-version=1")),
        "environment": environment,
    }
    iso = result["isolation"]
    result["ok"] = (
        iso["files_mode"] == "copy" and iso["uploads_mode"] == "empty" and iso["auth_mode"] == "empty"
        and iso["copied_equal"] and iso["copied"] == 25 and iso["base_after_preview_writes"] == 25
        and iso["files_bytes"] == result["base"]["bytes"]
        and len(iso["preview_buckets"]) == 2 and len(iso["preview_keys"]) == 2
        and iso["own_directory"] is not None
        and iso["own_directory"]["domain"] == f"pr-11-filesauth-id.{DOMAIN}"
        and iso["own_client_redirects"] == [[f"https://pr-11-files.{DOMAIN}/auth/callback"]]
        and iso["base_client_redirects"] == [[f"https://files.{DOMAIN}/auth/callback"]]
        and not result["removed"]["preview_buckets_left"] and not result["removed"]["preview_keys_left"]
        and result["removed"]["preview_bucket_answers"] is None
        and result["removed"]["realms_left"] == sorted(result["base"]["realms"])
        and result["removed"]["base_objects"] == 25 and result["removed"]["base_clients"] == 1
    )
    return result


# ------------------------------------------------------------------ binding matrix (ADR-0121)

MATRIX = {
    # app component -> (namespace binding, class, language)
    "go": ("gocounter", "GoCounter", "go"),
    "py": ("pycounter", "PyCounter", "python"),
    "rs": ("rscounter", "RsCounter", "rust"),
    "ts": ("tscounter", "TsCounter", "typescript"),
    "edge": ("jscounter", "JsCounter", "javascript"),
}


def matrix_manifest():
    images = json.loads(os.environ["E2E_MATRIX_IMAGES"])
    resources = "\n".join(
        f"  {ns}: {{ kind: durable_object, class_name: {cls}, component: {comp} }}"
        for comp, (ns, cls, _) in MATRIX.items()
    )
    components = []
    for comp in ("go", "py", "rs", "ts"):
        components.append(f"""  {comp}:
    kind: api
    image: {images[comp]}
    port: 8080
    health: {{ path: /healthz, interval: 10s, timeout: 2s }}
    routes:
      - {{ host: {comp}.matrix.{DOMAIN}, access: {{ public: true }}, websocket: true }}""")
    components.append(f"""  edge:
    kind: isolate
    image: {images["edge"]}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
    routes:
      - {{ host: edge.matrix.{DOMAIN}, access: {{ public: true }}, websocket: true }}""")
    return f"""version: 1
name: matrix
resources:
{resources}
  db: {{ kind: postgres, database: e2edb }}
components:
""" + "\n".join(components) + "\n"


def matrix_get(app, path, timeout=60):
    status, body, elapsed = gateway_get(f"{app}.matrix.{DOMAIN}", path, timeout)
    try:
        value = json.loads(body)
    except ValueError:
        value = body.decode(errors="replace")
    return status, value, elapsed


def matrix_call(app, ns, name, method, *args):
    query = "?args=" + urllib.parse.quote(json.dumps(list(args))) if args else ""
    status, value, elapsed = matrix_get(app, f"/call/{ns}/{urllib.parse.quote(name)}/{method}{query}")
    if status != 200 or not isinstance(value, dict) or "result" not in value:
        return {"status": status, "body": value}, elapsed
    return value["result"], elapsed


def ws_connect(host, path):
    """A WebSocket through the gateway's TLS port (RFC 6455, client side, text frames only)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((PUBLIC, HTTPS_PORT), timeout=30)
    tls = ctx.wrap_socket(sock, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = tls.recv(1)
        if not chunk:
            raise SystemExit(f"websocket {host}{path}: closed during the handshake: {head!r}")
        head += chunk
    status = int(head.split(b" ", 2)[1])
    if status != 101:
        raise SystemExit(f"websocket {host}{path}: {head!r}")
    return tls


def ws_send(tls, text):
    data = text.encode()
    mask = os.urandom(4)
    header = bytes([0x81])
    if len(data) < 126:
        header += bytes([0x80 | len(data)])
    else:
        header += bytes([0x80 | 126]) + struct.pack(">H", len(data))
    tls.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def ws_recv(tls):
    def exact(n):
        out = b""
        while len(out) < n:
            chunk = tls.recv(n - len(out))
            if not chunk:
                raise SystemExit("websocket closed")
            out += chunk
        return out
    first, second = exact(2)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack(">H", exact(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", exact(8))[0]
    payload = exact(length)
    if first & 0x0F == 0x8:
        return None
    return payload.decode(errors="replace")


def matrix_deploy(state):
    tenant = state["tenant"]
    app = state.get("apps", {}).get("matrix")
    if app:
        # Run again on a kept installation: the new manifest, a new deployment.
        tenant_api(state, "PUT", f"/tenants/{tenant}/applications/{app}?api-version=1",
                   {"manifest": matrix_manifest()})
    else:
        created = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1",
                             {"manifest": matrix_manifest()})
        app = created["id"]
    d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{app}/deployments?api-version=1",
                   {"environment": "production"})
    done = wait_deployment(state, app, d["id"])
    state.setdefault("apps", {})["matrix"] = app
    save_state(state)
    return app, done


def matrix_hosts(state, app, limit=180):
    path = f"/tenants/{state['tenant']}/applications/{app}/environments/production/objects/hosts?api-version=1"
    deadline, hosts = time.time() + limit, []
    while time.time() < deadline:
        hosts = tenant_api(state, "GET", path)["hosts"]
        running = [h for h in hosts if h["state"] == "running"]
        if len(running) == 5:
            break
        time.sleep(2)
    return hosts


def matrix():
    """The binding matrix of ADR-0121 on a real installation."""
    state = load_state()
    result = {}
    app, done = matrix_deploy(state)
    result["deploy"] = done["status"]
    if done["status"] != "succeeded":
        log(json.dumps(done)[:2000])
        result["ok"] = False
        return result
    for comp in MATRIX:
        wait_routed(f"{comp}.matrix.{DOMAIN}")
    hosts = matrix_hosts(state, app)
    result["hosts"] = sorted(
        f"{h['component'] or 'workerd'}:{h['runtime']}:{h['language']}:{h['state']}" for h in hosts)
    view = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{app}?api-version=1")
    result["languages"] = {r["name"]: r.get("language") for r in view["resources"]
                           if r["kind"] == "durable_object"}
    run = str(int(time.time()))

    # Every runtime calls every class: RPC by name twice (1, 2), whoami, fetch.
    cells, timings = {}, []
    for caller in MATRIX:
        for comp, (ns, _cls, language) in MATRIX.items():
            name = f"{caller}-{comp}-{run}"
            first, _ = matrix_call(caller, ns, name, "increment", 1)
            second, elapsed = matrix_call(caller, ns, name, "increment", 1)
            who, _ = matrix_call(caller, ns, name, "whoami")
            status, fetched, _ = matrix_get(caller, f"/fetch/{ns}/{name}")
            timings.append(elapsed * 1000)
            ok = (first == 1 and second == 2 and isinstance(who, dict)
                  and who.get("language") == language and who.get("name") == name
                  and status == 200 and fetched == f"{language}:{name}")
            cells[f"{caller}->{comp}"] = "ok" if ok else {"first": first, "second": second,
                                                         "whoami": who, "fetch": [status, fetched]}
    result["cells"] = cells
    result["rpc_ms_p50"] = round(statistics.median(timings), 1)
    # One object, every caller: a single instance counts them all.
    shared = {}
    for comp, (ns, _, _) in MATRIX.items():
        counts = [matrix_call(caller, ns, f"shared-{run}", "increment", 1)[0] for caller in MATRIX]
        shared[comp] = counts
    result["shared"] = shared
    # Classes call classes of the other languages (from inside their events).
    order = list(MATRIX)
    relays = {}
    for i, comp in enumerate(order):
        target = order[(i + 1) % len(order)]
        ns, target_ns = MATRIX[comp][0], MATRIX[target][0]
        got, _ = matrix_call(comp, ns, f"relay-{run}", "relay", target_ns, f"relayed-{comp}-{run}")
        relays[f"{comp}->{target}"] = got
    result["relays"] = relays
    # Storage: key-value and SQL agree.
    counted, _ = matrix_call("go", "pycounter", f"go-py-{run}", "count")
    result["storage"] = counted
    # Alarms: armed 2 s ahead from each class's own runtime, each fires once.
    for comp, (ns, _, _) in MATRIX.items():
        matrix_call(comp, ns, f"alarm-{run}", "arm", 2000)
    deadline, alarms = time.time() + 60, {}
    while time.time() < deadline:
        alarms = {comp: matrix_call(comp, ns, f"alarm-{run}", "alarms")[0]
                  for comp, (ns, _, _) in MATRIX.items()}
        if all(v == 1 for v in alarms.values()):
            break
        time.sleep(1)
    result["alarms"] = alarms
    # Hibernating WebSockets: a message, the object evicted (no event for 15 s), another message.
    sockets = {}
    for comp, (ns, _, language) in MATRIX.items():
        try:
            tls = ws_connect(f"{comp}.matrix.{DOMAIN}", f"/ws/{ns}/room-{run}")
            ws_send(tls, "hi")
            sockets[comp] = (tls, [ws_recv(tls)], language)
        except SystemExit as err:
            sockets[comp] = (None, [str(err)], language)
    time.sleep(15)
    for comp, (tls, seen, _) in sockets.items():
        if tls is not None:
            try:
                ws_send(tls, "again")
                seen.append(ws_recv(tls))
            finally:
                tls.close()
    result["websockets"] = {comp: seen for comp, (_, seen, _) in sockets.items()}
    ws_ok = all(seen == [f"{language}:hi", f"{language}:again"]
                for _, seen, language in sockets.values())
    # PostgreSQL from the isolate through the proxy's pool.
    status, pg, _ = matrix_get("edge", "/pg")
    result["postgres_from_isolate"] = [status, pg]
    # Backups and a restore of an environment with class hosts.
    result["restore"] = matrix_restore(state, app, run)
    expected_cells = all(v == "ok" for v in cells.values())
    result["ok"] = (
        expected_cells
        and all(v == [1, 2, 3, 4, 5] for v in shared.values())
        and all(v == 1 for v in relays.values())
        and counted == {"kv": 2, "rows": 2}
        and all(v == 1 for v in alarms.values())
        and ws_ok
        and status == 200 and isinstance(pg, dict) and pg.get("answer") == 42
        and result["restore"].get("ok") is True
        and len([h for h in hosts if h["state"] == "running"]) == 5
    )
    return result


def sleepy_manifest():
    """One Go class host in an environment that sleeps (ADR-0121 §2)."""
    images = json.loads(os.environ["E2E_MATRIX_IMAGES"])
    idle = os.environ.get("E2E_IDLE", "1m")
    return f"""version: 1
name: sleepy
resources:
  counters: {{ kind: durable_object, class_name: GoCounter, component: go }}
components:
  go:
    kind: api
    image: {images["go"]}
    port: 8080
    health: {{ path: /healthz, interval: 10s, timeout: 2s }}
    routes:
      - {{ host: go.sleepy.{DOMAIN}, access: {{ public: true }} }}
environments:
  production:
    scale_to_zero: {{ idle: {idle} }}
"""


def seconds(text):
    """`1m`, `90s` or `2h` in seconds."""
    units = {"s": 1, "m": 60, "h": 3600}
    return int(text[:-1]) * units[text[-1]] if text[-1] in units else int(text)


def matrix_sleep():
    """Class hosts of sleeping environments (ADR-0121 §2): the environment falls asleep and its
    class host stops after the runner's idle time; it starts again for an alarm (which fires
    while the environment sleeps) and stops again; a request wakes the environment and the
    object's storage is what it was."""
    state = load_state()
    tenant = state["tenant"]
    result = {}
    app = state.get("apps", {}).get("sleepy")
    if app:
        tenant_api(state, "PUT", f"/tenants/{tenant}/applications/{app}?api-version=1",
                   {"manifest": sleepy_manifest()})
    else:
        app = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1",
                         {"manifest": sleepy_manifest()})["id"]
    state.setdefault("apps", {})["sleepy"] = app
    save_state(state)
    d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{app}/deployments?api-version=1",
                   {"environment": "production"})
    done = wait_deployment(state, app, d["id"])
    result["deploy"] = done["status"]
    result["app"] = app
    hosts_path = (f"/tenants/{tenant}/applications/{app}/environments/production/objects/hosts"
                  "?api-version=1")

    def host_state():
        hosts = tenant_api(state, "GET", hosts_path)["hosts"]
        return hosts[0]["state"] if hosts else None

    def wait_for(check, limit):
        deadline = time.time() + limit
        while time.time() < deadline:
            if check():
                return True
            time.sleep(1)
        return False

    def call(method, *args):
        query = "?args=" + urllib.parse.quote(json.dumps(list(args))) if args else ""
        status, body, elapsed = gateway_get(f"go.sleepy.{DOMAIN}",
                                            f"/call/counters/{name}/{method}{query}", 120)
        try:
            return json.loads(body).get("result"), elapsed
        except (ValueError, AttributeError):
            return {"status": status, "body": body.decode(errors="replace")[:300]}, elapsed

    if not wait_for(lambda: host_state() == "running", 180):
        result["ok"] = False
        result["error"] = f"class host not running: {host_state()}"
        return result
    name = f"sleepy-{int(time.time())}"
    before = [call("increment", 1)[0], call("increment", 1)[0]]
    idle = seconds(os.environ.get("E2E_IDLE", "1m"))
    # Due well after the environment fell asleep and its class host stopped.
    armed, _ = call("arm", (idle + 120) * 1000)
    alarm_at = armed / 1000 if isinstance(armed, (int, float)) else time.time() + idle + 120
    result["before"] = before
    def scale_state():
        # The control plane records the environment's scale to zero at its next pass.
        listed = tenant_api(state, "GET", f"/tenants/{tenant}/applications/{app}/scale?api-version=1")
        return listed[0]["state"] if listed else None

    asleep_env = wait_for(lambda: scale_state() == "idle", idle + 120)
    slept_at = time.time()
    stopped = wait_for(lambda: host_state() == "asleep", 120)
    result["class_host_stopped_after_env_idle_s"] = round(time.time() - slept_at, 1)
    result["stopped_before_alarm_s"] = round(alarm_at - time.time(), 1)
    # Started for the alarm while the environment still sleeps, and stopped again after it.
    seen_running = None
    while time.time() < alarm_at + 30:
        if host_state() == "running" and scale_state() == "idle":
            seen_running = round(time.time() - alarm_at, 1)
            break
        time.sleep(1)
    result["class_host_running_for_alarm_s"] = seen_running
    asleep_again = wait_for(lambda: host_state() == "asleep", 120)
    result["asleep_again"] = asleep_again
    env_still_idle = scale_state() == "idle"
    # A request wakes the environment: the object's storage is what it was, the alarm fired once.
    started = time.time()
    after, _ = call("increment", 1)
    result["wake_request_ms"] = round((time.time() - started) * 1000)
    alarms, _ = call("alarms")
    result["after"] = after
    result["alarms"] = alarms
    result["ok"] = (
        done["status"] == "succeeded" and before == [1, 2] and asleep_env and stopped
        and seen_running is not None and asleep_again and env_still_idle
        and after == 3 and alarms == 1
    )
    return result



# ------------------------------------------------------------------ Workers projects (ADR-0122)

WORKERS_FILES = ["wrangler.json", "wrangler.jsonc", "wrangler.toml", "package.json", ".dev.vars.example",
                 "cloudflare.config.ts"]

# What each project must answer through the gateway, beyond 200 on its first path:
# path -> a text the body contains ("" for any body).
WORKERS_CHECKS = {
    "d1-template": {"/": "author"},
    "hello-world-do-template": {"/": "Hello, World!"},
    "vite-react-template": {"/": "root", "/api/": "Cloudflare", "/no/such/page": "root"},
    "workflows-starter-template": {"/": ""},
    "to-do-list-kv-template": {"/": ""},
    "r2-explorer-template": {"/": ""},
    "email-routing-template": {"/": ""},
    "workers-builds-notifications-template": {"/": ""},
    "durable-chat-template": {"/": ""},
    # create-cloudflare's own expectations (its e2e test-config.ts, verifyDeploy).
    "fw-analog": {"/": "The fullstack Angular meta-framework"},
    # C3's template allows only `localhost` (AngularAppEngine allowedHosts); @angular/ssr answers
    # 400 for any other host, on Cloudflare's workers.dev as here (ADR-0122 addendum A2).
    "fw-angular": {"/": "is not allowed"},
    "fw-astro": {"/": "Hello, Astronaut!"},
    "fw-docusaurus": {"/": "Dinosaurs are cool"},
    "fw-gatsby": {"/": "Gatsby!"},
    "fw-hono": {"/message": "Hello Hono!"},
    "fw-next": {"/": "vinext"},
    "fw-nuxt": {"/": "Welcome to Nuxt!"},
    "fw-qwik": {"/": "Welcome to Qwik"},
    "fw-react-router": {"/": "React Router"},
    "fw-redwood": {"/": "RedwoodSDK"},
    "fw-solid": {"/": "Hello world"},
    "fw-svelte": {"/": "Welcome to SvelteKit"},  # the minimal template's page (C3 2.75.4 still names "SvelteKit app")
    "fw-tanstack-start": {"/": "TanStack Start Starter"},
    "fw-vike": {"/": "Vike"},
    "fw-vue": {"/": "Vite App"},
    # Waku 1.0.0-alpha.10's template answers / with its client shell; wrangler dev (Cloudflare's own
    # runtime) answers the same build identically.
    "fw-waku": {"/": "<script>import(\"/assets/index-"},
}


# Answers that are not 200, as Cloudflare gives them for the unchanged project.
WORKERS_STATUS = {"fw-angular": 400}


def workers_host(name):
    return f"{name[:60].strip('-')}.{DOMAIN}"


def workers_translate(name):
    state = load_state()
    files = {}
    for f in WORKERS_FILES:
        path = f"/workers/{name}/{f}"
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                files[f] = fh.read()
    body = {"files": files, "host": workers_host(name)}
    # The build's output of a cf CLI project (cloudflare.config.ts), once it was built.
    built = f"/state/workers/{name}/build.log"
    if os.path.exists(built):
        with open(built, encoding="utf-8", errors="replace") as fh:
            body["build_output"] = fh.read()[-(1 << 20):]
    t = tenant_api(state, "POST", f"/tenants/{state['tenant']}/applications/translate?api-version=1", body)
    out = f"/state/workers/{name}"
    os.makedirs(out, exist_ok=True)
    problems = [d for d in t["diagnostics"] if d["level"] == "error"]
    if t["ok"]:
        with open(f"{out}/manifest.yaml", "w", encoding="utf-8") as fh:
            fh.write(t["manifest"])
        with open(f"{out}/Dockerfile", "w", encoding="utf-8") as fh:
            fh.write(t["dockerfiles"]["worker"])
        with open(f"{out}/components", "w", encoding="utf-8") as fh:
            fh.write("\n".join(sorted(t["dockerfiles"])) + "\n")
    return {"ok": t["ok"], "project": name, "source": t["source"], "deferred": t.get("deferred", False),
            "framework": (t["framework"] or {}).get("id"),
            "errors": problems, "warnings": [d["code"] + " " + d["path"] for d in t["diagnostics"] if d["level"] == "warning"]}


def workers_deploy(name):
    state = load_state()
    tenant = state["tenant"]
    base = f"/state/workers/{name}"
    with open(f"{base}/manifest.yaml", encoding="utf-8") as fh:
        manifest = fh.read()
    with open(f"{base}/image", encoding="utf-8") as fh:
        image = fh.read().strip()
    with open(f"{base}/components", encoding="utf-8") as fh:
        components = [c for c in fh.read().split() if c]
    apps = state.setdefault("workers", {})
    started = time.time()
    if name in apps:
        tenant_api(state, "PUT", f"/tenants/{tenant}/applications/{apps[name]}?api-version=1", {"manifest": manifest})
    else:
        apps[name] = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1",
                                {"manifest": manifest})["id"]
        save_state(state)
    d = tenant_api(state, "POST", f"/tenants/{tenant}/applications/{apps[name]}/deployments?api-version=1",
                   {"environment": "production", "images": {c: image for c in components}})
    done = wait_deployment(state, apps[name], d["id"])
    result = {"project": name, "deployment": done["status"], "deploy_s": round(time.time() - started, 1),
              "checks": {}}
    if done["status"] != "succeeded":
        result["ok"] = False
        result["error"] = json.dumps(done)[:1500]
        return result
    host = workers_host(name)
    wait_routed_any(host)
    ok = True
    for path, text in WORKERS_CHECKS.get(name, {"/": ""}).items():
        # A 5xx right after the switch is retried twice (recorded as `retries`): the first
        # request of a new environment may race its bindings becoming reachable.
        retries = 0
        while True:
            try:
                # Pages as a browser opens them; API paths as code fetches them (no navigation,
                # so a single-page app's index does not answer them).
                status, body, elapsed = workers_get(host, path, navigate=not path.startswith(("/api", "/message")))
                body = body.decode("utf-8", "replace")
            except OSError as e:
                status, body, elapsed = 0, str(e), 0
            if status < 500 or retries == 2:
                break
            retries += 1
            time.sleep(3)
        passed = status == WORKERS_STATUS.get(name, 200) and len(body) > 0 and text in body
        ok = ok and passed
        result["checks"][path] = {"status": status, "ok": passed, "ms": round(elapsed * 1000),
                                  **({"retries": retries} if retries else {}),
                                  **({} if passed else {"body": body[:400]})}
    extra = WORKERS_EXTRA.get(name)
    if extra:
        passed, detail = extra(state, apps[name], host)
        result["checks"][extra.__name__] = {"ok": passed, "detail": detail}
        ok = ok and passed
    result["ok"] = ok
    return result


def workers_workflow_runs(state, app, host):
    """C3's workflow example: an instance created through the Worker runs its first step and
    then waits for its event (the replay protocol through a WorkflowEntrypoint class)."""
    status, body, _ = workers_get(host, "/", navigate=False)
    instance = json.loads(body)["id"] if status == 200 else None
    deadline, last = time.time() + 90, None
    while instance and time.time() < deadline:
        status, body, _ = workers_get(host, f"/?instanceId={instance}", navigate=False)
        if status == 200:
            last = json.loads(body)["status"]["status"]
            if last in ("waiting", "complete"):
                return True, last
        time.sleep(3)
    return False, f"instance {instance}: {last}"


def workers_cron_fires(state, app, host):
    """C3's scheduled example: its cron trigger fires and scheduled() answers."""
    deadline = time.time() + 150
    while time.time() < deadline:
        runs = tenant_api(state, "GET", f"/tenants/{state['tenant']}/applications/{app}/triggers?api-version=1")["runs"]
        done = [r for r in runs if r["status"] == "succeeded"]
        if done:
            return True, done[0]["scheduled_at"]
        time.sleep(5)
    return False, "no succeeded cron run"


WORKERS_EXTRA = {
    "c3-hello-world-workflows": workers_workflow_runs,
    "c3-scheduled": workers_cron_fires,
}


def workers_get(host, path, hops=3, navigate=True):
    """GET through the gateway, following the app's own redirects on the same host, as a browser
    does (e.g. the KV to-do list redirects / to a new list)."""
    elapsed_total = 0.0
    for _ in range(hops + 1):
        status, body, elapsed, location = gateway_request_located(host, path, navigate)
        elapsed_total += elapsed
        if status not in (301, 302, 303, 307, 308) or not location:
            return status, body, elapsed_total
        parsed = urllib.parse.urlsplit(location)
        if parsed.netloc and parsed.hostname != host:
            return status, body, elapsed_total
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return status, body, elapsed_total


def gateway_request_located(host, path, navigate=True, timeout=60):
    """GET through the gateway with the answer's Location header."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    with socket.create_connection((PUBLIC, HTTPS_PORT), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            mode = "Accept: text/html,*/*\r\nSec-Fetch-Mode: navigate\r\n" if navigate else "Accept: */*\r\n"
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{mode}"
                        f"Connection: close\r\n\r\n".encode())
            chunks = []
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
    elapsed = time.monotonic() - started
    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0], 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    return status, body, elapsed, headers.get("location")


def wait_routed_any(host, limit=120):
    """Until the gateway routes the host (anything but its own `no_route` answer)."""
    deadline = time.time() + limit
    while time.time() < deadline:
        try:
            status, body, _ = gateway_get(host, "/")
            if not (status == 404 and b'"no_route"' in body):
                return True
        except OSError:
            pass
        time.sleep(1)
    return False

def matrix_restore(state, app, run):
    base = f"/tenants/{state['tenant']}/applications/{app}/environments/production/objects"
    name = f"keep-{run}"
    before = [matrix_call("go", "gocounter", name, "increment", 1)[0] for _ in range(3)]
    before.append(matrix_call("py", "pycounter", name, "increment", 1)[0])
    asked = tenant_api(state, "POST", f"{base}/backups?api-version=1")
    started, found = time.time(), None
    while time.time() - started < 120:
        page = tenant_api(state, "GET", f"{base}/backups?api-version=1&limit=20")
        found = next((x for x in page["backups"] if x.get("request") == asked["id"]), None)
        if found:
            break
        time.sleep(0.5)
    after = matrix_call("go", "gocounter", name, "increment", 1)[0]
    if not found:
        return {"ok": False, "before": before, "backup": None}
    started = time.time()
    d = tenant_api(state, "POST", f"{base}/restore?api-version=1", {"backup": found["id"]})
    deployed = wait_deployment(state, app, d["id"])
    outcome = restore_outcome(base, limit=180)
    deadline, restored = time.time() + 180, None
    while time.time() < deadline:
        restored, _ = matrix_call("go", "gocounter", name, "count")
        if isinstance(restored, dict) and "kv" in restored:
            break
        time.sleep(1)
    py_restored, _ = matrix_call("py", "pycounter", name, "count")
    return {
        "before": before, "after_backup": after, "backup_files": found["files"],
        "restore": outcome, "deployment": deployed["status"], "go": restored, "py": py_restored,
        "request_to_answer_s": round(time.time() - started, 1),
        "ok": (before == [1, 2, 3, 1] and after == 4 and isinstance(restored, dict)
               and restored.get("kv") == 3 and isinstance(py_restored, dict)
               and py_restored.get("kv") == 1
               and (outcome or {}).get("state") == "applied"),
    }


# ------------------------------------------------------------------ email (ADR-0157 §4)

MAIL_DOMAIN = "mail." + DOMAIN
SMTP_PORT = int(os.environ.get("E2E_SMTP_PORT", "2525"))
MAILPIT = os.environ.get("E2E_MAILPIT", "http://mailpit:8025")


def stream():
    """Stream (ADR-0131 and its addendum of 2026-12-06): a direct creator upload through the
    gateway onto the Stream host's own listener, a real transcode by the opngw-transcoder
    container on the runner, HLS playback (manifest, rendition, init and media segment) through
    the gateway, then signed URLs; the video is deleted afterwards."""
    state = load_state()
    tenant = state["tenant"]
    host = f"stream.{DOMAIN}"
    base = f"/tenants/{tenant}/stream"
    with open("/state/stream.mp4", "rb") as f:
        video = f.read()
    direct = tenant_api(state, "POST", f"{base}/direct_upload", {"maxDurationSeconds": 60})["result"]
    uid, url = direct["uid"], direct["uploadURL"]
    if not url.startswith(f"https://{host}/upload/"):
        raise SystemExit(f"upload URL not on the Stream host: {url}")
    boundary = "e2e-stream"
    form = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"e2e.mp4\"\r\n"
            f"Content-Type: video/mp4\r\n\r\n").encode() + video + f"\r\n--{boundary}--\r\n".encode()
    status, body, _ = gateway_request(host, "POST", url.split(host, 1)[1], body=form,
                                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    if status != 200:
        raise SystemExit(f"upload through the Stream host: {status} {body[:300]!r}")
    started = time.monotonic()
    while True:
        view = tenant_api(state, "GET", f"{base}/{uid}")["result"]
        if view["status"]["state"] in ("ready", "error") or time.monotonic() - started > 600:
            break
        time.sleep(3)
    if view["status"]["state"] != "ready":
        raise SystemExit(f"transcode: {view['status']}")
    transcoded = round(time.monotonic() - started, 1)

    def playlist(prefix, name):
        status, text, _ = gateway_get(host, f"/{prefix}/manifest/{name}")
        if status != 200 or not text.startswith(b"#EXTM3U"):
            raise SystemExit(f"{name}: {status} {text[:200]!r}")
        lines = text.decode().splitlines()
        uris = [l for l in lines if l and not l.startswith("#")]
        uris += [l.split('URI="', 1)[1].split('"', 1)[0] for l in lines if 'URI="' in l]
        return uris

    def fetched(prefix):
        rendition = playlist(prefix, "video.m3u8")[0]
        files = playlist(prefix, rendition)
        sizes = {}
        for name in files[:1] + files[-1:]:
            status, data, _ = gateway_get(host, f"/{prefix}/manifest/{name}")
            if status != 200 or not data:
                raise SystemExit(f"segment {name}: {status}")
            sizes[name] = len(data)
        return rendition, sizes

    rendition, segments = fetched(uid)
    tenant_api(state, "POST", f"{base}/{uid}", {"requireSignedURLs": True})
    # The DASH manifest was never asked for, so no cache of the gateways holds it.
    unsigned, _, _ = gateway_get(host, f"/{uid}/manifest/video.mpd")
    if unsigned == 200:
        raise SystemExit("a video with requireSignedURLs played without a token")
    token = tenant_api(state, "POST", f"{base}/{uid}/token", {})["result"]["token"]
    _, signed = fetched(token)
    tampered, _, _ = gateway_get(host, f"/{token[:-2]}xx/manifest/video.m3u8")
    if tampered == 200:
        raise SystemExit("a tampered token played")
    tenant_api(state, "DELETE", f"{base}/{uid}")
    return {"ok": True, "uid": uid, "transcode_seconds": transcoded, "duration": view.get("duration"),
            "rendition": rendition, "segments": segments, "signed_segments": signed,
            "unsigned_status": unsigned, "tampered_status": tampered}


def mail_onboard():
    state = load_state()
    tenant = state["tenant"]
    view = tenant_api(state, "POST", f"/tenants/{tenant}/email/onboarding",
                      {"name": MAIL_DOMAIN, "purpose": "both", "dns": "manual"})
    records = [{"type": r["type"], "name": r["name"], "value": r["value"],
                "priority": r.get("priority")} for r in view["records"]]
    state["mail"] = {"domain": view["domain"], "routing": view.get("routing"), "records": records}
    save_state(state)
    return {"ok": bool(records), "domain": view["domain"], "records": records,
            "routing": view.get("routing")}


def relaxed_body(body):
    lines = body.split(b"\r\n")
    # Leading whitespace collapses to one space, trailing whitespace goes (RFC 6376 §3.4.4).
    out = []
    for line in lines:
        collapsed = b""
        in_ws = False
        for ch in line:
            if ch in (0x20, 0x09):
                in_ws = True
                continue
            if in_ws:
                collapsed += b" "
                in_ws = False
            collapsed += bytes([ch])
        out.append(collapsed)
    while out and out[-1] == b"":
        out.pop()
    return b"".join(line + b"\r\n" for line in out)


def relaxed_header(name, value):
    value = value.replace(b"\r\n", b"")
    value = b" ".join(value.replace(b"\t", b" ").split())
    return name.strip().lower() + b":" + value


def dkim_verify(raw, key_record):
    """Verifies the first DKIM-Signature of `raw` (rsa-sha256, relaxed/relaxed) against the
    `v=DKIM1; …; p=…` record: returns (ok, tags)."""
    from cryptography.hazmat.primitives.asymmetric import padding
    head, _, body = raw.partition(b"\r\n\r\n")
    fields = []
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] += b"\r\n" + line
        else:
            fields.append(line)
    parsed = [(f.split(b":", 1)[0], f.split(b":", 1)[1]) for f in fields if b":" in f]
    signature = next(((n, v) for n, v in parsed if n.strip().lower() == b"dkim-signature"), None)
    if signature is None:
        return False, {"error": "no DKIM-Signature"}
    tags = {}
    for part in signature[1].replace(b"\r\n", b"").split(b";"):
        if b"=" in part:
            k, v = part.split(b"=", 1)
            tags[k.strip().decode()] = b"".join(v.split()).decode()
    if tags.get("a") != "rsa-sha256" or tags.get("c", "simple/simple") != "relaxed/relaxed":
        return False, tags
    if base64.b64encode(hashlib.sha256(relaxed_body(body)).digest()).decode() != tags["bh"]:
        return False, {**tags, "error": "body hash"}
    remaining = list(parsed)
    signed = b""
    for name in tags["h"].split(":"):
        for i in range(len(remaining) - 1, -1, -1):
            if remaining[i][0].strip().lower() == name.strip().lower().encode():
                signed += relaxed_header(*remaining.pop(i)) + b"\r\n"
                break
    unsigned_value = re_b_tag(signature[1])
    signed += relaxed_header(signature[0], unsigned_value)
    key_tags = dict(p.strip().split("=", 1) for p in key_record.split(";") if "=" in p)
    public = serialization.load_der_public_key(base64.b64decode("".join(key_tags["p"].split())))
    try:
        public.verify(base64.b64decode(tags["b"]), signed, padding.PKCS1v15(), hashes.SHA256())
    except Exception as err:  # noqa: BLE001 - the verdict is what counts
        return False, {**tags, "error": f"signature: {err}"}
    return True, tags


def re_b_tag(value):
    """The DKIM-Signature value with the b= tag's value emptied (RFC 6376 §3.7)."""
    out, i = b"", 0
    parts = value.split(b";")
    for n, part in enumerate(parts):
        key = part.split(b"=", 1)[0].strip()
        if key == b"b":
            part = part.split(b"=", 1)[0] + b"="
        out += part + (b";" if n < len(parts) - 1 else b"")
    return out


def mailpit_find(subject, limit=120):
    deadline = time.time() + limit
    while time.time() < deadline:
        status, _, listed = call("GET", f"{MAILPIT}/api/v1/messages?limit=200")
        if status == 200:
            for m in listed.get("messages", []):
                if m.get("Subject") == subject:
                    _, _, raw = call("GET", f"{MAILPIT}/api/v1/message/{m['ID']}/raw", raw=True)
                    return m, raw
        time.sleep(2)
    return None, None


def smtp_send(mail_from, rcpt, subject, body="Hello from the e2e driver.\r\n", raw=None):
    """Sends into the gateway's SMTP listener on the host's published port with STARTTLS;
    returns (code, text) of the outcome."""
    import smtplib
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    message = raw or (f"From: Alice <{mail_from}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\n"
                      f"Message-ID: <{subject}@sender.{DOMAIN}>\r\nDate: "
                      f"{time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\n"
                      f"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n{body}").encode()
    with smtplib.SMTP(PUBLIC, SMTP_PORT, local_hostname=f"client.sender.{DOMAIN}", timeout=60) as smtp:
        banner = smtp.ehlo()
        smtp.starttls(context=ctx)
        smtp.ehlo()
        try:
            refused = smtp.sendmail(mail_from, [rcpt], message)
        except smtplib.SMTPRecipientsRefused as err:
            code, text = list(err.recipients.values())[0]
            return code, text.decode(errors="replace")
        except smtplib.SMTPDataError as err:
            return err.smtp_code, err.smtp_error.decode(errors="replace")
        except smtplib.SMTPResponseException as err:
            return err.smtp_code, err.smtp_error.decode(errors="replace")
        return 250, json.dumps({"refused": {k: list(v) for k, v in refused.items()}, "ehlo": banner[0]})


def mail_inbox(key, limit=120):
    deadline = time.time() + limit
    while time.time() < deadline:
        status, body, _ = gateway_get(f"mailer.{DOMAIN}", "/mail/inbox?key=" + urllib.parse.quote(key))
        if status == 200 and body.strip() not in (b"", b"null"):
            return json.loads(body)
        time.sleep(2)
    return None


def mail():
    state = load_state()
    tenant = state["tenant"]
    plan = state["mail"]
    domain = plan["domain"]
    run = str(int(time.time()))
    result = {"domain": domain}

    # 1. The plan is in the lab resolver: the domain verifies for sending and routing.
    deadline = time.time() + 180
    while True:
        view = tenant_api(state, "POST", f"/tenants/{tenant}/email/onboarding/{domain}/verify", {})
        if view["status"] == "active" or time.time() > deadline:
            break
        time.sleep(5)
    result["onboarding"] = view["status"]
    result["steps"] = {s["id"]: s["status"] for s in view["steps"]}
    if view["status"] != "active":
        log(json.dumps(view)[:3000])
        return {**result, "ok": False}
    routing = view.get("routing") or {}
    address_domain = routing.get("address_domain") or domain

    # 2. The isolate `mailer`: an email binding limited to the domain, an email() handler.
    sender = f"app@{domain}"
    manifest = f"""version: 1
name: mailer
resources:
  config: {{ kind: kv }}
  mail: {{ kind: email, allowed_sender_addresses: [{sender}] }}
components:
  web:
    kind: isolate
    image: {os.environ["E2E_ISOLATE_IMAGE"]}
    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}
    routes:
      - {{ host: mailer.{DOMAIN}, access: {{ public: true }} }}
    triggers:
      email: true
environments:
  production: {{}}
"""
    # A rerun of the step on a kept installation reuses the application and its rules.
    if "mailer" in state.get("apps", {}):
        created = {"id": state["apps"]["mailer"]}
        result["deployment"] = "kept"
    else:
        created = tenant_api(state, "POST", f"/tenants/{tenant}/applications?api-version=1",
                             {"manifest": manifest})
        d = tenant_api(state, "POST",
                       f"/tenants/{tenant}/applications/{created['id']}/deployments?api-version=1",
                       {"environment": "production"})
        done = wait_deployment(state, created["id"], d["id"])
        result["deployment"] = done["status"]
        if done["status"] != "succeeded":
            log(json.dumps(done)[:2000])
            return {**result, "ok": False}
        state.setdefault("apps", {})["mailer"] = created["id"]
        save_state(state)
    wait_routed(f"mailer.{DOMAIN}")
    tenant_api(state, "POST", f"/tenants/{tenant}/email/routing/rules", expect=(201, 409), body={
        "domain": routing.get("domain") or domain, "match": "address", "local_part": "inbox",
        "action": "worker",
        "worker": {"application_id": created["id"], "environment": "production", "component": "web"}})

    # 3. Sending (M22 outcome): env.mail.send() → the queue → the relay (Mailpit), DKIM-signed.
    subject = f"e2e-send-{run}"
    status, body, _ = gateway_get(f"mailer.{DOMAIN}", "/mail/send?" + urllib.parse.urlencode(
        {"from": sender, "to": f"someone@inbox.{DOMAIN}", "subject": subject}))
    result["send"] = {"status": status, "body": json.loads(body or b"null")}
    found, raw = mailpit_find(subject)
    key = next((r["value"] for r in plan["records"] if r["type"] == "TXT"
                and "._domainkey." in r["name"]), None)
    if raw is None or key is None:
        return {**result, "mailpit": found is not None, "ok": False}
    verified, tags = dkim_verify(raw, key)
    from_header = raw.partition(b"\r\n\r\n")[0].decode(errors="replace")
    result["dkim"] = {"verified": verified, "d": tags.get("d"), "s": tags.get("s"),
                      "h": tags.get("h"), "error": tags.get("error"),
                      "aligned": tags.get("d") == domain and f"@{domain}" in from_header}

    # The same message unchanged once more, into the gateway: opngw's own checks agree
    # (dkim=pass); email() stores it under its subject.
    code, text = smtp_send(f"check@sender.{DOMAIN}", f"inbox@{address_domain}", None, raw=raw)
    stored = mail_inbox(subject) if code == 250 else None
    result["dkim_inbound"] = {"code": code, "auth": (stored or {}).get("authentication_results")}

    # 4. Receiving (M26 outcome): SMTP with STARTTLS into the gateway → email() → a reply.
    subject = f"e2e-inbound-{run}"
    code, text = smtp_send(f"alice@sender.{DOMAIN}", f"inbox@{address_domain}", subject)
    stored = mail_inbox(subject) if code == 250 else None
    reply, reply_raw = mailpit_find(f"Re: {subject}")
    result["inbound"] = {
        "code": code, "answer": text[:200], "handler": stored,
        "reply_in_mailpit": reply is not None,
        "reply_to": (reply or {}).get("To"),
        "reply_dkim": dkim_verify(reply_raw, key)[0] if reply_raw else False,
    }
    code, text = smtp_send(f"alice@sender.{DOMAIN}", f"nobody@{address_domain}", f"e2e-unknown-{run}")
    result["unknown_recipient"] = {"code": code, "answer": text[:200]}
    code, text = smtp_send(f"alice@sender.{DOMAIN}", f"inbox@{address_domain}", f"reject-{run}")
    result["rejected"] = {"code": code, "answer": text[:200]}
    # 5. Forwarding to a person's inbox: the destination confirms the link of its verification
    #    mail (read from Mailpit), then mail to people-<run>@ arrives there with an SRS sender.
    me = f"me-{run}@inbox.{DOMAIN}"
    tenant_api(state, "POST", f"/tenants/{tenant}/email/routing/destinations", {"address": me})
    token = None
    deadline = time.time() + 120
    while token is None and time.time() < deadline:
        status, _, listed = call("GET", f"{MAILPIT}/api/v1/messages?limit=200")
        for m in (listed or {}).get("messages", []) if status == 200 else []:
            if any(t.get("Address") == me for t in m.get("To") or []):
                _, _, raw_v = call("GET", f"{MAILPIT}/api/v1/message/{m['ID']}/raw", raw=True)
                import quopri
                text = quopri.decodestring(raw_v).decode(errors="replace")
                found_t = text.split("confirm?token=", 1)
                if len(found_t) == 2:
                    token = found_t[1].split()[0]
        if token is None:
            time.sleep(2)
    confirmed = None
    if token:
        status, _, confirmed = call("POST", "http://127.0.0.1:8080/api/v1/email/destinations/confirm",
                                    {"token": token})
    tenant_api(state, "POST", f"/tenants/{tenant}/email/routing/rules", expect=(201, 409), body={
        "domain": routing.get("domain") or domain, "match": "address", "local_part": f"people-{run}",
        "action": "forward", "destinations": [me]})
    subject = f"e2e-forward-{run}"
    code, text = smtp_send(f"alice@sender.{DOMAIN}", f"people-{run}@{address_domain}", subject)
    forwarded, forwarded_raw = mailpit_find(subject)
    return_path = ""
    if forwarded:
        _, _, summary = call("GET", f"{MAILPIT}/api/v1/message/{forwarded['ID']}")
        return_path = (summary or {}).get("ReturnPath") or ""
    result["forward"] = {"confirmed": confirmed, "code": code, "arrived": forwarded is not None,
                         "to": (forwarded or {}).get("To"), "return_path": return_path}

    activity = tenant_api(state, "GET", f"/tenants/{tenant}/email/routing/activity")
    outcomes = [e.get("outcome") for e in activity.get("events", [])]
    result["activity"] = outcomes[:10]

    auth = (stored or {}).get("authentication_results") or ""
    inbound_auth = result["dkim_inbound"]["auth"] or ""
    result["ok"] = (
        result["deployment"] in ("succeeded", "kept")
        and result["send"]["status"] == 200 and verified and result["dkim"]["aligned"]
        and "dkim=pass" in inbound_auth
        and result["inbound"]["code"] == 250 and stored is not None
        and stored.get("to") == f"inbox@{address_domain}" and "spf=pass" in auth
        and result["inbound"]["reply_in_mailpit"] and result["inbound"]["reply_dkim"]
        and result["unknown_recipient"]["code"] == 550
        and 500 <= result["rejected"]["code"] < 600
        and "handled" in outcomes
        and result["forward"]["arrived"] and "SRS0" in return_path.upper()
    )
    return result


if __name__ == "__main__":
    step = sys.argv[1]
    if step == "setup":
        out = setup()
    elif step == "deploy":
        out = deploy()
    elif step == "sdk":
        out = sdk()
    elif step == "isolate":
        out = isolate()
    elif step == "kvq":
        out = kvq()
    elif step == "objects":
        out = objects()
    elif step == "objects-backup":
        out = objects_backup()
    elif step == "objects-restore-here":
        out = objects_restore_here()
    elif step == "objects-restore-fails":
        out = objects_restore_fails()
    elif step == "objects-runner-gone":
        out = objects_runner_gone()
    elif step == "objects-restore":
        out = objects_restore()
    elif step == "branches":
        out = branches()
    elif step == "replicas-key":
        out = replicas_key()
    elif step == "replicas":
        out = replicas()
    elif step == "replicas-cleanup":
        out = replicas_cleanup()
    elif step == "previews":
        out = previews()
    elif step == "matrix":
        out = matrix()
    elif step == "matrix-sleep":
        out = matrix_sleep()
    elif step == "workers-translate":
        out = workers_translate(sys.argv[2])
    elif step == "workers-deploy":
        out = workers_deploy(sys.argv[2])
    elif step == "stream":
        out = stream()
    elif step == "mail-onboard":
        out = mail_onboard()
    elif step == "mail":
        out = mail()
    elif step.startswith("monorepo-"):
        import monorepo
        out = monorepo.run(step, sys.argv[2:])
    elif step == "coldstart":
        out = coldstart(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 10)
    else:
        raise SystemExit(f"unknown step {step}")
    print(json.dumps(out))
