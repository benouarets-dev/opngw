//! Stream playback (ADR-0131 §6): `<base>/<uid or token>/manifest/video.m3u8` (and `.mpd`, the
//! renditions' playlists and segments next to them), `/thumbnails/thumbnail.jpg` (`width`,
//! `height`, `fit`), `/downloads/default.mp4`, `/iframe` and `/watch`. The base is the Stream host
//! (`[hosting.stream] host`, a cached platform route of the gateways) or
//! `/api/v1/stream/play` on the console origin. Videos with `requireSignedURLs` take only a token
//! in place of the uid; `allowedOrigins` is checked for manifests and the player. Segments are
//! immutable and cached for a year; manifests for a minute once the video is ready.

use std::net::IpAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use std::collections::HashMap;

use super::AppStateRef;
use crate::stream::{self as core, Video, state as vstate, token};

/// The public playback routes (nested below `/api/v1`).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/stream/play/{id}/manifest/{file}", get(manifest))
        .route("/stream/play/{id}/thumbnails/{file}", get(thumbnail))
        .route("/stream/play/{id}/downloads/{file}", get(download))
        .route("/stream/play/{id}/iframe", get(player))
        .route("/stream/play/{id}/watch", get(player))
}

fn refuse(status: StatusCode, message: &str) -> Response {
    let mut response = (status, message.to_owned()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The client's address: the last `X-Forwarded-For` entry (the gateway appends the peer).
fn client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
}

fn origin_of(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))
        .and_then(|v| v.to_str().ok())
}

/// What a playback request may reach.
struct Grant {
    video: Video,
    downloadable: bool,
}

#[allow(clippy::result_large_err)] // the refusal is the answer
/// Resolves a uid or token to its video and checks the token's rules and the allowed origins.
async fn resolve(
    state: &AppStateRef,
    id: &str,
    headers: &HeaderMap,
    check_origin: bool,
) -> Result<Grant, Response> {
    let not_found = || refuse(StatusCode::NOT_FOUND, "video not found");
    let db = core::db(state).map_err(|_| not_found())?;
    let grant = if core::valid_uid(id) {
        let video = db.video(id).await.ok().flatten().ok_or_else(not_found)?;
        if video.require_signed_urls {
            return Err(refuse(
                StatusCode::UNAUTHORIZED,
                "this video requires a signed URL",
            ));
        }
        Grant {
            video,
            downloadable: true,
        }
    } else {
        let denied = || refuse(StatusCode::UNAUTHORIZED, "the token is not valid");
        let kid = token::kid_of(id).ok_or_else(denied)?;
        let (key, _) = db.key(&kid).await.ok().flatten().ok_or_else(denied)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = token::verify(id, &key.n, &key.e, now).ok_or_else(denied)?;
        let video = db
            .video(&claims.sub)
            .await
            .ok()
            .flatten()
            .filter(|v| v.tenant == key.tenant)
            .ok_or_else(not_found)?;
        let country = headers.get("cf-ipcountry").and_then(|v| v.to_str().ok());
        if !claims.allows(client_ip(headers), country) {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "the token's access rules refuse this client",
            ));
        }
        Grant {
            video,
            downloadable: claims.downloadable,
        }
    };
    if check_origin && !core::origin_allowed(&grant.video.allowed_origins, origin_of(headers)) {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "this origin may not play the video",
        ));
    }
    Ok(grant)
}

fn content_type(file: &str) -> &'static str {
    match file.rsplit('.').next().unwrap_or_default() {
        "m3u8" => "application/vnd.apple.mpegurl",
        "mpd" => "application/dash+xml",
        "m4s" => "video/iso.segment",
        "mp4" => "video/mp4",
        "m4a" => "audio/mp4",
        "ts" => "video/mp2t",
        "vtt" => "text/vtt",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        _ => "application/octet-stream",
    }
}

fn valid_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 128
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Streams a file of the video from the bucket.
async fn serve(
    state: &AppStateRef,
    video: &Video,
    key: &str,
    cache: &'static str,
    headers: &HeaderMap,
) -> Response {
    let Ok((client, bucket)) = core::bucket(state, video.tenant).await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "Stream is not available");
    };
    let response = match client.get(&bucket, key).await {
        Ok(Some(response)) => response,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not found"),
        Err(_) => return refuse(StatusCode::BAD_GATEWAY, "the object storage failed"),
    };
    let length = response.headers().get(header::CONTENT_LENGTH).cloned();
    let mut answer = Response::new(Body::new(response.into_body()));
    let h = answer.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(key)),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Some(length) = length {
        h.insert(header::CONTENT_LENGTH, length);
    }
    cors(h, headers, video);
    answer
}

fn cors(h: &mut HeaderMap, request: &HeaderMap, video: &Video) {
    let origin = request.get(header::ORIGIN).cloned();
    match origin {
        Some(origin) if !video.allowed_origins.is_empty() => {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            h.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
        _ => {
            h.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
        }
    }
}

async fn manifest(
    State(state): State<AppStateRef>,
    Path((id, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !valid_file(&file) {
        return refuse(StatusCode::NOT_FOUND, "not found");
    }
    let playlist = std::path::Path::new(&file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("m3u8") || e.eq_ignore_ascii_case("mpd"));
    let grant = match resolve(&state, &id, &headers, playlist).await {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    if !grant.video.ready_to_stream() {
        return refuse(StatusCode::NOT_FOUND, "the video is not ready to stream");
    }
    let cache = if !playlist {
        "public, max-age=31536000, immutable"
    } else if grant.video.state == vstate::READY {
        "public, max-age=60"
    } else {
        "no-cache"
    };
    let key = core::object_key(&grant.video.uid, &format!("manifest/{file}"));
    serve(&state, &grant.video, &key, cache, &headers).await
}

async fn thumbnail(
    State(state): State<AppStateRef>,
    Path((id, file)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if file != "thumbnail.jpg" {
        return refuse(StatusCode::NOT_FOUND, "not found");
    }
    let grant = match resolve(&state, &id, &headers, false).await {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    let key = core::object_key(&grant.video.uid, "thumbnail.jpg");
    let size = |name: &str| {
        query
            .get(name)
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| (1..=2000).contains(v))
    };
    let (width, height) = (size("width"), size("height"));
    if width.is_none() && height.is_none() {
        return serve(&state, &grant.video, &key, "public, max-age=3600", &headers).await;
    }
    let Ok((client, bucket)) = core::bucket(&state, grant.video.tenant).await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "Stream is not available");
    };
    let bytes = match client.get(&bucket, &key).await {
        Ok(Some(response)) => {
            use http_body_util::BodyExt as _;
            match response.into_body().collect().await {
                Ok(body) => body.to_bytes(),
                Err(_) => return refuse(StatusCode::BAD_GATEWAY, "the object storage failed"),
            }
        }
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not found"),
        Err(_) => return refuse(StatusCode::BAD_GATEWAY, "the object storage failed"),
    };
    let fit = query.get("fit").map_or("crop", String::as_str).to_owned();
    let options = [
        width.map(|w| format!("width={w}")),
        height.map(|h| format!("height={h}")),
        Some(format!(
            "fit={}",
            match fit.as_str() {
                "clip" | "scale" => "scale-down",
                "crop" => "cover",
                other => other,
            }
        )),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(",");
    let resized = tokio::task::spawn_blocking(move || {
        let transform = opngw_images::Transform::parse_url(&options)?;
        let output = json!({ "format": "jpeg" });
        let output =
            opngw_images::Output::from_json(output.as_object().unwrap_or(&serde_json::Map::new()))?;
        opngw_images::process(&opngw_images::Request {
            input: &bytes,
            transforms: vec![transform],
            draws: Vec::new(),
            output,
            accept: None,
            width_hint: None,
        })
    })
    .await;
    match resized {
        Ok(Ok(processed)) => {
            let mut response = Response::new(Body::from(processed.body));
            let h = response.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            );
            cors(h, &headers, &grant.video);
            response
        }
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &e.message),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "the thumbnail failed"),
    }
}

async fn download(
    State(state): State<AppStateRef>,
    Path((id, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if file != "default.mp4" {
        return refuse(StatusCode::NOT_FOUND, "not found");
    }
    let grant = match resolve(&state, &id, &headers, false).await {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    if !grant.downloadable {
        return refuse(StatusCode::FORBIDDEN, "the token does not allow downloads");
    }
    if grant.video.download.as_deref() != Some("ready") {
        return refuse(StatusCode::NOT_FOUND, "the video has no download");
    }
    let key = core::object_key(&grant.video.uid, "downloads/default.mp4");
    let mut response = serve(&state, &grant.video, &key, "public, max-age=3600", &headers).await;
    if let Ok(value) =
        HeaderValue::from_str(&format!("attachment; filename=\"{}.mp4\"", grant.video.uid))
    {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// A minimal player: hls.js for browsers without native HLS.
async fn player(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let grant = match resolve(&state, &id, &headers, true).await {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    let title = grant
        .video
        .meta
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Video")
        .replace(['<', '>', '&', '"'], "");
    let page = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>html,body{{margin:0;height:100%;background:#000}}video{{width:100%;height:100%}}</style>
<script src="https://cdn.jsdelivr.net/npm/hls.js@1.5.20/dist/hls.min.js"></script></head>
<body><video id="v" controls playsinline poster="thumbnails/thumbnail.jpg"></video>
<script>
const v = document.getElementById("v"), src = "manifest/video.m3u8";
if (v.canPlayType("application/vnd.apple.mpegurl")) v.src = src;
else if (window.Hls && Hls.isSupported()) {{ const h = new Hls(); h.loadSource(src); h.attachMedia(v); }}
</script></body></html>"#
    );
    let mut response = Response::new(Body::from(page));
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// The router with its state; with `[hosting.stream] host` it also serves that host.
pub(super) fn on_host(router: Router<AppStateRef>, state: AppStateRef) -> Router {
    let host = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.stream.as_ref())
        .and_then(|s| s.host.clone());
    let router = router.with_state(state);
    match host {
        Some(host) => by_host(router, host),
        None => router,
    }
}

/// Serves the Stream host: `/<id>/…` is playback, `/upload/<secret>` the upload URLs and
/// `/jobs/…` the transcoders' job API; other hosts reach `router` unchanged.
pub(super) fn by_host(router: Router, host: String) -> Router {
    use axum::extract::Request;
    use axum::middleware::{Next, from_fn};
    Router::new().fallback_service(router).layer(from_fn(
        move |mut request: Request, next: Next| {
            let host = host.clone();
            async move {
                let on_host = request
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name))
                    .is_some_and(|h| h.eq_ignore_ascii_case(&host));
                if on_host {
                    let path = request.uri().path();
                    let target = if path.starts_with("/upload/") || path.starts_with("/jobs/") {
                        format!("/api/v1/stream{path}")
                    } else {
                        format!("/api/v1/stream/play{path}")
                    };
                    let target = match request.uri().query() {
                        Some(query) => format!("{target}?{query}"),
                        None => target,
                    };
                    if let Ok(uri) = target.parse() {
                        *request.uri_mut() = uri;
                    }
                }
                next.run(request).await
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::header;
    use axum::routing::any;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;

    /// What the Stream host's listener passes on: playback, upload URLs and the job API under
    /// `/api/v1/stream`, with the query; other hosts unchanged.
    #[tokio::test]
    async fn the_stream_host_is_mapped_onto_the_api_paths() {
        let echo =
            Router::new().fallback(any(
                |request: Request| async move { request.uri().to_string() },
            ));
        let app = by_host(echo, "stream.example.com".into());
        let get = |host: &'static str, path: &'static str| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .header(header::HOST, host)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };
        assert_eq!(
            get("stream.example.com", "/abc/manifest/video.m3u8").await,
            "/api/v1/stream/play/abc/manifest/video.m3u8"
        );
        assert_eq!(
            get("Stream.Example.com:443", "/upload/s3cret").await,
            "/api/v1/stream/upload/s3cret"
        );
        assert_eq!(
            get("stream.example.com", "/jobs/j1/files/a?x=1").await,
            "/api/v1/stream/jobs/j1/files/a?x=1"
        );
        assert_eq!(get("app.example.com", "/abc").await, "/abc");
    }
}
