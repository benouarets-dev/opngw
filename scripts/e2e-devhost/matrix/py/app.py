"""Matrix application in Python of scripts/e2e-devhost.sh (opngw ADR-0121): the routes and the
class of matrix/go/main.go, as PyCounter, in a plain ASGI application served by uvicorn."""

import asyncio
import json
import time
from urllib.parse import parse_qs, unquote

import opngw
from opngw.objects import DurableObject, Response

LANGUAGE = "python"
env = opngw.from_env()


class PyCounter(DurableObject):
    def __init__(self, ctx, env):
        super().__init__(ctx, env)
        ctx.block_concurrency_while(
            lambda: ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS log (n INTEGER)")
        )

    def increment(self, by):
        n = (self.ctx.storage.get("count") or 0) + by
        self.ctx.storage.put("count", n)
        self.ctx.storage.sql.exec("INSERT INTO log VALUES (?)", n)
        return n

    def count(self):
        kv = self.ctx.storage.get("count") or 0
        rows = self.ctx.storage.sql.exec("SELECT count(*) AS rows FROM log").one()["rows"]
        return {"kv": kv, "rows": rows}

    def arm(self, ms):
        at = time.time() * 1000 + ms
        self.ctx.storage.set_alarm(at)
        return int(at)

    def alarms(self):
        return self.ctx.storage.get("alarms") or 0

    def alarm(self, info):
        self.ctx.storage.put("alarms", self.alarms() + 1)

    def relay(self, ns, name):
        return self.env.durable_object(ns).get_by_name(name).call("increment", 1)

    def whoami(self):
        return {"language": LANGUAGE, "name": self.ctx.id.name}

    def fetch(self, request):
        if (request.headers.get("upgrade") or "").lower() == "websocket":
            self.ctx.accept_web_socket(request, tags=["chat"])
            return Response()
        return Response.text(f"{LANGUAGE}:{self.ctx.id.name}")

    def web_socket_message(self, ws, message):
        ws.send(f"{LANGUAGE}:{message}")


async def respond(send, status, body, content_type="application/json"):
    data = body if isinstance(body, bytes) else body.encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", content_type.encode())]})
    await send({"type": "http.response.body", "body": data})


async def routes(scope, receive, send):
    parts = [unquote(p) for p in scope["path"].split("/") if p]
    if scope["type"] == "websocket":
        if len(parts) == 3 and parts[0] == "ws":
            stub = env.durable_object(parts[1]).get_by_name(parts[2])
            await opngw.forward_websocket(stub, scope, receive, send)
        else:
            await send({"type": "websocket.close", "code": 1008})
        return
    if scope["type"] != "http":
        return
    if scope["path"] == "/healthz":
        return await respond(send, 200, "ok", "text/plain")
    query = parse_qs(scope.get("query_string", b"").decode())
    if len(parts) == 4 and parts[0] == "call":
        args = json.loads(query.get("args", ["[]"])[0])
        stub = env.durable_object(parts[1]).get_by_name(parts[2])
        try:
            result = await asyncio.to_thread(stub.call, parts[3], *args)
            return await respond(send, 200, json.dumps({"result": result}))
        except opngw.OpngwError as error:
            return await respond(send, 500, json.dumps({"error": str(error)}))
    if len(parts) == 3 and parts[0] == "fetch":
        stub = env.durable_object(parts[1]).get_by_name(parts[2])
        answer = await asyncio.to_thread(stub.fetch, "http://object/hello")
        return await respond(send, answer.status, answer.read(), "text/plain")
    await respond(send, 404, "not found", "text/plain")


app = opngw.Invocations(objects=[PyCounter]).asgi(routes)
