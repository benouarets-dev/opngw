"""Test application of scripts/e2e-devhost.sh: an HTTP server on :8080 that exercises the bindings.

  GET /            -> {"boot": <start time>, "pid": ...}            (hello, cold starts)
  GET /sdk         -> SDK RPC v1 against SQLite and the bucket, PostgreSQL through the pooling
                      proxy (ADR-0083); {"ok": bool, "checks": {...}}
  GET /probe?t=host:port,...  -> TCP connect results from inside the environment's network

Standard library only, except pg8000 (pure Python PostgreSQL driver with SCRAM-SHA-256).
"""

import base64
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BOOT = time.time()
BINDINGS = os.environ.get("OPNGW_BINDINGS_URL", "http://opngw-bindings")


def rpc(method, path, body=None, headers=None):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            hdrs.setdefault("content-type", "application/json")
        else:
            data = body
    req = urllib.request.Request(BINDINGS + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def check_sqlite(name):
    out = {}
    status, _, body = rpc("POST", f"/v1/sqlite/{name}/query", {
        "batch": [
            {"sql": "CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY, at REAL, big INTEGER, b BLOB)"},
            {"sql": "INSERT INTO hits (at, big, b) VALUES (?, ?, ?)",
             "params": [time.time(), 9007199254740993, {"blob": base64.b64encode(b"\x00opngw").decode()}]},
            {"sql": "SELECT count(*) AS n, max(big) AS big FROM hits"},
        ]})
    out["batch_status"] = status
    result = json.loads(body) if status == 200 else {"raw": body.decode(errors="replace")}
    out["result"] = result.get("results", [None])[-1] if status == 200 else result
    if status == 200:
        rows = result["results"][2]["rows"]
        out["ok"] = rows[0][0] >= 1 and rows[0][1] == "9007199254740993"
    else:
        out["ok"] = False
    status, _, body = rpc("POST", f"/v1/sqlite/{name}/query", {"sql": "SELEC nonsense"})
    out["sql_error"] = [status, json.loads(body).get("error", {}).get("code")]
    out["ok"] = out["ok"] and out["sql_error"] == [400, "sql"]
    return out


def check_bucket(name):
    out = {}
    key = "e2e/hello world.txt"
    path = f"/v1/buckets/{name}/objects/" + "/".join(urllib.parse.quote(s, safe="") for s in key.split("/"))
    payload = b"hello from the e2e test " * 100
    status, _, body = rpc("PUT", path, payload, {"content-type": "text/plain", "x-opngw-meta-run": "e2e"})
    out["put"] = [status, json.loads(body) if status == 200 else body.decode(errors="replace")]
    status, headers, body = rpc("GET", path)
    out["get"] = [status, len(body), headers.get("x-opngw-meta-run") or headers.get("X-Opngw-Meta-Run")]
    status, headers, body = rpc("GET", path, headers={"range": "bytes=0-4"})
    out["range"] = [status, body.decode(errors="replace")]
    status, _, body = rpc("GET", f"/v1/buckets/{name}/objects?prefix=e2e/")
    listed = json.loads(body) if status == 200 else {}
    out["list"] = [status, [o["key"] for o in listed.get("objects", [])]]
    status, _, _ = rpc("DELETE", path)
    out["delete"] = status
    status, headers, _ = rpc("HEAD", path)
    out["head_after_delete"] = [status, headers.get("x-opngw-error")]
    out["ok"] = (out["put"][0] == 200 and out["get"][:2] == [200, len(payload)]
                 and out["get"][2] == "e2e" and out["range"] == [206, "hello"]
                 and key in out["list"][1] and out["delete"] == 204
                 and out["head_after_delete"][0] == 404)
    return out


def check_postgres(name):
    import pg8000.native as pg

    out = {}
    status, _, body = rpc("GET", f"/v1/postgres/{name}?role=owner")
    owner = json.loads(body)
    out["describe_owner"] = [status, owner.get("host"), owner.get("port"), owner.get("user")]
    status, _, body = rpc("GET", f"/v1/postgres/{name}?role=app")
    app = json.loads(body)
    out["describe_app"] = [status, app.get("host"), app.get("port"), app.get("user")]

    def connect(desc):
        return pg.Connection(desc["user"], host=desc["host"], port=int(desc["port"]),
                             database=desc["database"], password=desc["password"], timeout=30)

    conn = connect(owner)
    conn.run("CREATE TABLE IF NOT EXISTS visits (id bigserial PRIMARY KEY, at timestamptz DEFAULT now())")
    conn.run("INSERT INTO visits DEFAULT VALUES")
    out["owner_count"] = conn.run("SELECT count(*) FROM visits")[0][0]
    conn.close()

    # 20 concurrent client sessions, three transactions each; the proxy pools them onto at most
    # ten server connections per environment, binding and role.
    pids, errors, lock = set(), [], threading.Lock()

    def client():
        try:
            c = connect(app)
            for _ in range(3):
                pid = c.run("SELECT pg_backend_pid() FROM (SELECT pg_sleep(0.1)) s")[0][0]
                c.run("SELECT count(*) FROM visits")
                with lock:
                    pids.add(pid)
            c.close()
        except Exception as err:  # noqa: BLE001 - reported to the driver
            with lock:
                errors.append(repr(err))

    started = time.time()
    threads = [threading.Thread(target=client) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out["pool"] = {"clients": 20, "server_pids": len(pids), "errors": errors[:3],
                   "seconds": round(time.time() - started, 2)}
    conn = connect(owner)
    out["server_connections_of_app_role"] = conn.run(
        "SELECT count(*) FROM pg_stat_activity WHERE usename = :u", u=app["user"])[0][0]
    conn.close()
    out["ok"] = (out["describe_owner"][0] == 200 and out["describe_app"][0] == 200
                 and out["owner_count"] >= 1 and not errors and 0 < len(pids) <= 10)
    return out


def sdk():
    checks = {}
    status, _, body = rpc("GET", "/v1/bindings")
    listed = json.loads(body) if status == 200 else {}
    checks["bindings"] = {"status": status, "names": sorted(listed.get("bindings", {})),
                          "env": sorted(json.loads(os.environ.get("OPNGW_BINDINGS", "{}")))}
    for name, fn in (("cache", check_sqlite), ("files", check_bucket), ("db", check_postgres)):
        try:
            checks[name] = fn(name)
        except Exception as err:  # noqa: BLE001
            checks[name] = {"ok": False, "error": repr(err)}
    ok = status == 200 and all(c.get("ok") for k, c in checks.items() if k != "bindings")
    return {"ok": ok, "checks": checks}


def probe(targets):
    result = {}
    for target in filter(None, targets.split(",")):
        host, _, port = target.rpartition(":")
        try:
            with socket.create_connection((host, int(port)), timeout=2):
                result[target] = "open"
        except socket.timeout:
            result[target] = "timeout"
        except OSError as err:
            result[target] = type(err).__name__
    return result


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/sdk":
            body = sdk()
        elif url.path == "/probe":
            body = probe(urllib.parse.parse_qs(url.query).get("t", [""])[0])
        else:
            body = {"boot": BOOT, "pid": os.getpid(), "component": os.environ.get("OPNGW_COMPONENT")}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
