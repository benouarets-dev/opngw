//! Matrix application in Rust of scripts/e2e-devhost.sh (opngw ADR-0121): the routes and the class
//! of matrix/go/main.go, as RsCounter, on a plain hyper server.

use std::convert::Infallible;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use opngw::objects::{DurableObject, Message, Response as ObjectResponse, State, WebSocket};
use opngw::{BoxError, Env, Error, Invocations};
use serde_json::{Value, json};

const LANGUAGE: &str = "rust";

struct RsCounter {
    ctx: State,
    env: Env,
}

impl RsCounter {
    fn count(&self) -> Result<i64, BoxError> {
        Ok(self.ctx.storage().get::<i64>("count")?.unwrap_or(0))
    }

    fn alarms(&self) -> Result<i64, BoxError> {
        Ok(self.ctx.storage().get::<i64>("alarms")?.unwrap_or(0))
    }
}

impl DurableObject for RsCounter {
    fn new(ctx: State, env: Env) -> Self {
        // Storage is synchronous here; the first event still waits for blockConcurrencyWhile.
        let _ = ctx
            .storage()
            .sql()
            .exec("CREATE TABLE IF NOT EXISTS log (n INTEGER)", &[]);
        let _ = ctx.block_concurrency_while(async { Ok::<_, BoxError>(()) });
        Self { ctx, env }
    }

    async fn rpc(&self, method: &str, args: Vec<Value>) -> Result<Value, BoxError> {
        let int = |i: usize| args.get(i).and_then(Value::as_i64).unwrap_or(0);
        let text = |i: usize| args.get(i).and_then(Value::as_str).unwrap_or("").to_owned();
        match method {
            "increment" => {
                let n = self.count()? + int(0);
                self.ctx.storage().put("count", &n)?;
                self.ctx
                    .storage()
                    .sql()
                    .exec("INSERT INTO log VALUES (?)", &[n.into()])?;
                Ok(json!(n))
            }
            "count" => {
                let mut cursor = self
                    .ctx
                    .storage()
                    .sql()
                    .exec("SELECT count(*) AS rows FROM log", &[])?;
                let rows: i64 = cursor.one()?.get("rows")?;
                Ok(json!({ "kv": self.count()?, "rows": rows }))
            }
            "arm" => {
                let at = SystemTime::now() + Duration::from_millis(u64::try_from(int(0))?);
                self.ctx.storage().set_alarm(at)?;
                Ok(json!(at.duration_since(SystemTime::UNIX_EPOCH)?.as_millis()))
            }
            "alarms" => Ok(json!(self.alarms()?)),
            "relay" => Ok(self
                .env
                .durable_object(&text(0))?
                .get_by_name(&text(1))
                .call("increment", (1,))
                .await?),
            "whoami" => Ok(json!({ "language": LANGUAGE, "name": self.ctx.id().name() })),
            _ => Err(Error::object("TypeError", format!("no method {method}")).into()),
        }
    }

    async fn alarm(&self, _info: opngw::objects::AlarmInfo) -> Result<(), BoxError> {
        let n = self.alarms()? + 1;
        self.ctx.storage().put("alarms", &n)?;
        Ok(())
    }

    async fn fetch(&self, request: opngw::objects::Request) -> Result<ObjectResponse, BoxError> {
        let upgrade = request
            .headers()
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if upgrade {
            self.ctx.accept_web_socket(&request, &["chat"])?;
            return Ok(ObjectResponse::empty());
        }
        let name = self.ctx.id().name().unwrap_or_default();
        Ok(ObjectResponse::text(format!("{LANGUAGE}:{name}")))
    }

    async fn web_socket_message(&self, ws: WebSocket, message: Message) -> Result<(), BoxError> {
        if let Message::Text(text) = message {
            ws.send(format!("{LANGUAGE}:{text}")).await?;
        }
        Ok(())
    }
}

type Body = http_body_util::combinators::BoxBody<Bytes, BoxError>;

fn full(status: u16, content_type: &str, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Full::new(body.into()).map_err(|never| match never {}).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|never| match never {}).boxed()))
}

async fn route(env: Env, invocations: Invocations, request: Request<Incoming>) -> Response<Body> {
    let path = request.uri().path().to_owned();
    let parts: Vec<String> = path
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| percent_decode(p))
        .collect();
    if parts.first().map(String::as_str) == Some("ws") && parts.len() == 3 {
        let Ok(namespace) = env.durable_object(&parts[1]) else {
            return full(404, "text/plain", "no namespace");
        };
        return match opngw::durable_object::forward_upgrade(&namespace.get_by_name(&parts[2]), request).await {
            Ok(response) => response.map(|b| b.map_err(|never| match never {}).boxed()),
            Err(e) => full(502, "text/plain", e.to_string()),
        };
    }
    let (head, body) = request.into_parts();
    let bytes = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
    if let Some(answer) = invocations
        .handle(&head.method, &path, &head.headers, &bytes)
        .await
    {
        let mut response = full(answer.status, "application/json", answer.body);
        *response.headers_mut() = answer.headers;
        return response;
    }
    if path == "/healthz" {
        return full(200, "text/plain", "ok");
    }
    match parts.first().map(String::as_str) {
        Some("call") if parts.len() == 4 => {
            let args: Vec<Value> = head
                .uri
                .query()
                .and_then(|q| q.strip_prefix("args="))
                .map(percent_decode)
                .and_then(|a| serde_json::from_str(&a).ok())
                .unwrap_or_default();
            let result = async {
                env.durable_object(&parts[1])?
                    .get_by_name(&parts[2])
                    .call(&parts[3], args)
                    .await
            }
            .await;
            match result {
                Ok(value) => full(200, "application/json", json!({ "result": value }).to_string()),
                Err(e) => full(500, "application/json", json!({ "error": e.to_string() }).to_string()),
            }
        }
        Some("fetch") if parts.len() == 3 => {
            let fetched = async {
                let request = Request::get("http://object/hello").body(Bytes::new())?;
                let response = env
                    .durable_object(&parts[1])?
                    .get_by_name(&parts[2])
                    .fetch(request)
                    .await?;
                let status = response.status().as_u16();
                let body = response.into_body().collect().await?.to_bytes();
                Ok::<_, BoxError>((status, body))
            }
            .await;
            match fetched {
                Ok((status, body)) => full(status, "text/plain", body),
                Err(e) => full(502, "text/plain", e.to_string()),
            }
        }
        _ => full(404, "text/plain", "not found"),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&text[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let env = Env::from_env()?;
    let invocations = Invocations::new().object::<RsCounter>("RsCounter");
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let (env, invocations) = (env.clone(), invocations.clone());
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let (env, invocations) = (env.clone(), invocations.clone());
                async move { Ok::<_, Infallible>(route(env, invocations, request).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}
