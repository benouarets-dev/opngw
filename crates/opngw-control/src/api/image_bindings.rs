//! The control plane's bindings API for `images` bindings (ADR-0131 §2), next to the email
//! bindings on the bindings listener. The runner's bindings proxy names the environment in the
//! path; the call reads and writes no tenant data, so it needs no token, but the environment's
//! live deployment must have an `images` resource of that name. Transformations run in
//! `opngw-images` on a bounded blocking pool. Errors are in the bindings RPC's shape (ADR-0083)
//! with the code `images_<Cloudflare's code>`.
//!
//! - `POST …/images/{name}/info`, body: the image → `{"format", "fileSize", "width", "height"}`
//! - `POST …/images/{name}/transform`, `multipart/form-data` with `options` (JSON), `image` and
//!   `draw-<n>` → the image with `content-type`, `x-opngw-images-width`/`-height`

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use opngw_core::manifest::ResourceKind;
use opngw_images::{Draw, Error as ImageError, Output, Request, Transform};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::AppStateRef;

/// Header that carries the error code (ADR-0083).
const ERROR_HEADER: &str = "x-opngw-error";
/// Largest request: the input, overlays and options.
const MAX_REQUEST: usize = opngw_images::MAX_INPUT + (16 << 20);
/// Time for one transformation (Cloudflare's 9529 after it).
const TIMEOUT: Duration = Duration::from_secs(30);
/// Most overlays of one call.
const MAX_DRAWS: usize = 16;

/// One transformation per core at a time.
static POOL: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
    Arc::new(Semaphore::new(cores))
});

/// The image bindings' routes (merged into the bindings API's router).
pub fn router(state: AppStateRef) -> Router {
    let root = "/v1/environments/{application}/{environment}/images/{name}";
    Router::new()
        .route(&format!("{root}/info"), post(info))
        .route(&format!("{root}/transform"), post(transform))
        .layer(DefaultBodyLimit::max(MAX_REQUEST))
        .with_state(state)
}

/// An error answer of the bindings RPC.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: String,
    message: String,
}

impl Failure {
    fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<ImageError> for Failure {
    fn from(e: ImageError) -> Self {
        Self::new(
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            format!("images_{}", e.code),
            e.message,
        )
    }
}

impl From<crate::store::StoreError> for Failure {
    fn from(e: crate::store::StoreError) -> Self {
        let e = super::ApiError::from(e);
        Self::new(e.status, e.code, e.message)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({ "error": { "code": self.code, "message": self.message } })),
        )
            .into_response();
        if let Ok(value) = HeaderValue::from_str(&self.code) {
            response.headers_mut().insert(ERROR_HEADER, value);
        }
        response
    }
}

fn invalid(message: impl Into<String>) -> Failure {
    ImageError::new(9432, message).into()
}

/// The environment's live deployment must have the `images` resource `name`.
async fn binding(
    state: &AppStateRef,
    (application, environment, name): (Uuid, &str, &str),
) -> Result<(), Failure> {
    let not_found = || {
        Failure::new(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            format!("{environment} has no live deployment with the images binding {name}"),
        )
    };
    let d = state
        .hosting
        .live_app_deployment(application, environment)
        .await?
        .ok_or_else(not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest).map_err(|_| not_found())?;
    manifest
        .resources
        .get(name)
        .filter(|spec| spec.kind == ResourceKind::Images)
        .map(|_| ())
        .ok_or_else(not_found)
}

/// Runs `work` on the blocking pool within [`TIMEOUT`].
async fn pooled<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ImageError> + Send + 'static,
) -> Result<T, Failure> {
    let permit = Arc::clone(&POOL)
        .acquire_owned()
        .await
        .map_err(|_| Failure::from(ImageError::new(9529, "the image pool is closed")))?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match tokio::time::timeout(TIMEOUT, task).await {
        Ok(Ok(result)) => result.map_err(Failure::from),
        Ok(Err(_)) => Err(ImageError::new(9523, "the transformation failed").into()),
        Err(_) => Err(ImageError::new(9529, "the transformation timed out").into()),
    }
}

/// `POST …/info`.
async fn info(
    State(state): State<AppStateRef>,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    body: Bytes,
) -> Result<Response, Failure> {
    binding(&state, (application, &environment, &name)).await?;
    let info = pooled(move || opngw_images::info(&body)).await?;
    Ok(Json(info.to_json()).into_response())
}

/// The parsed `options` part.
struct Call {
    transforms: Vec<Transform>,
    draws: Vec<(String, Vec<Transform>, Map<String, Value>)>,
    output: Output,
}

fn transforms(value: Option<&Value>) -> Result<Vec<Transform>, Failure> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let list = value
        .as_array()
        .ok_or_else(|| invalid("transforms must be a list"))?;
    list.iter()
        .map(|t| {
            let map = t
                .as_object()
                .ok_or_else(|| invalid("a transform must be an object"))?;
            Transform::from_json(map, false).map_err(Failure::from)
        })
        .collect()
}

fn parse_call(options: &[u8]) -> Result<Call, Failure> {
    let value: Value =
        serde_json::from_slice(options).map_err(|e| invalid(format!("options: {e}")))?;
    let draws = match value.get("draws") {
        None => Vec::new(),
        Some(Value::Array(list)) if list.len() <= MAX_DRAWS => list
            .iter()
            .map(|d| {
                let map = d
                    .as_object()
                    .ok_or_else(|| invalid("a draw must be an object"))?;
                let part = map
                    .get("image")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("a draw names its image part"))?
                    .to_owned();
                Ok((part, transforms(map.get("transforms"))?, map.clone()))
            })
            .collect::<Result<_, Failure>>()?,
        Some(_) => {
            return Err(invalid(format!(
                "draws must be a list of at most {MAX_DRAWS}"
            )));
        }
    };
    let output = value
        .get("output")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("output is required"))?;
    Ok(Call {
        transforms: transforms(value.get("transforms"))?,
        draws,
        output: Output::from_json(output)?,
    })
}

#[allow(clippy::cast_possible_truncation)] // pixel offsets, rounded
fn position(map: &Map<String, Value>, key: &str) -> Option<i64> {
    map.get(key)
        .and_then(Value::as_f64)
        .map(|v| v.round() as i64)
}

/// `POST …/transform`.
#[allow(clippy::cast_possible_truncation)] // the opacity, 0–1
async fn transform(
    State(state): State<AppStateRef>,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Response, Failure> {
    binding(&state, (application, &environment, &name)).await?;
    let mut options: Option<Bytes> = None;
    let mut image: Option<Bytes> = None;
    let mut parts: Vec<(String, Bytes)> = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| invalid(format!("multipart: {e}")))?
    {
        let field_name = field.name().unwrap_or_default().to_owned();
        let bytes = field
            .bytes()
            .await
            .map_err(|e| invalid(format!("multipart: {e}")))?;
        match field_name.as_str() {
            "options" => options = Some(bytes),
            "image" => image = Some(bytes),
            n if n.starts_with("draw-") && parts.len() < MAX_DRAWS => {
                parts.push((field_name, bytes));
            }
            _ => return Err(invalid(format!("unexpected part {field_name}"))),
        }
    }
    let call = parse_call(&options.ok_or_else(|| invalid("the options part is missing"))?)?;
    let image = image.ok_or_else(|| invalid("the image part is missing"))?;
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let processed = pooled(move || {
        let mut draws = Vec::new();
        for (part, transforms, map) in &call.draws {
            let input = parts
                .iter()
                .find(|(n, _)| n == part)
                .map(|(_, b)| b.as_ref())
                .ok_or_else(|| ImageError::new(9432, format!("the part {part} is missing")))?;
            let repeat = match map.get("repeat") {
                Some(Value::Bool(true)) => (true, true),
                Some(Value::String(s)) if s == "x" => (true, false),
                Some(Value::String(s)) if s == "y" => (false, true),
                _ => (false, false),
            };
            draws.push(Draw {
                input,
                transforms: transforms.clone(),
                opacity: map.get("opacity").and_then(Value::as_f64).unwrap_or(1.0) as f32,
                repeat,
                top: position(map, "top"),
                left: position(map, "left"),
                bottom: position(map, "bottom"),
                right: position(map, "right"),
            });
        }
        opngw_images::process(&Request {
            input: &image,
            transforms: call.transforms.clone(),
            draws,
            output: call.output.clone(),
            accept: accept.as_deref(),
            width_hint: None,
        })
    })
    .await?;
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, processed.content_type.to_owned()),
            (
                header::HeaderName::from_static("x-opngw-images-width"),
                processed.width.to_string(),
            ),
            (
                header::HeaderName::from_static("x-opngw-images-height"),
                processed.height.to_string(),
            ),
        ],
        processed.body,
    )
        .into_response();
    for warning in processed.warnings {
        if let Ok(value) = HeaderValue::from_str(&format!("cf-images 299 \"{warning}\"")) {
            response.headers_mut().append(header::WARNING, value);
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn options_part() {
        let call = parse_call(
            br#"{"transforms":[{"width":10}],"draws":[{"image":"draw-0","opacity":0.5}],"output":{"format":"image/png"}}"#,
        )
        .unwrap();
        assert_eq!(call.transforms.len(), 1);
        assert_eq!(call.draws[0].0, "draw-0");
        assert!(parse_call(br#"{"transforms":[]}"#).is_err());
        let f = parse_call(br#"{"output":{}}"#).err().unwrap();
        assert_eq!(f.code, "images_9432");
        let f = parse_call(br#"{"transforms":[{"fit":"x"}],"output":{"format":"png"}}"#)
            .err()
            .unwrap();
        assert_eq!(
            (f.status, f.code.as_str()),
            (StatusCode::BAD_REQUEST, "images_9401")
        );
    }
}
