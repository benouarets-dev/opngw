"""Driver of scripts/e2e-devhost.sh. Runs inside the control container's network namespace
(`docker run --network container:<control>`), so it reaches the management APIs on 127.0.0.1:8080
(tenant) and 127.0.0.1:8081 (platform) without publishing them.

  driver.py setup               first user with a software passkey (none attestation), session
  driver.py deploy              standalone PostgreSQL, applications `hello`, `sdk` and the isolate
                                `edge`, deployments
  driver.py sdk                 bindings checks through the gateway (GET /sdk) and isolation probes
  driver.py isolate             `edge`: routed through the gateway, env.db and env.files
  driver.py coldstart <app> <runs>  waits for the app to sleep, times the held request, repeats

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
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DOMAIN = os.environ.get("E2E_DOMAIN", "e2e.test")
TENANT_ORIGIN = f"https://app.{DOMAIN}"
PLATFORM_ORIGIN = f"https://admin.{DOMAIN}"
STATE = os.environ.get("E2E_STATE", "/state/driver.json")
PUBLIC = os.environ.get("E2E_PUBLIC_ADDRESS", "127.0.0.1")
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
    """HTTPS request to the gateway's public port (self-signed default certificate, SNI = host)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    with socket.create_connection((PUBLIC, 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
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
    elif step == "coldstart":
        out = coldstart(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 10)
    else:
        raise SystemExit(f"unknown step {step}")
    print(json.dumps(out))
