//! Stream's one-time upload URLs (ADR-0131 §4): `…/stream/upload/<secret>`, needing no
//! credential (the secret is the credential; only its SHA-256 is stored). tus uploads take
//! `HEAD` and `PATCH` (chunks a multiple of 256 KiB and at least 5 MiB except the last, at most
//! 200 MiB, all the same size); direct creator uploads take one `POST` with a `multipart` `file`.
//! Browsers may call them from any origin.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;

use super::AppStateRef;
use super::stream::{EXPOSED, StreamError, file_part, ok};
use crate::clock;
use crate::store::stream::Upload;
use crate::stream::{self as core, state as vstate};

/// The public upload routes (nested below `/api/v1`).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new().route(
        "/stream/upload/{secret}",
        any(upload).layer(DefaultBodyLimit::max(core::MAX_CHUNK + (1 << 20))),
    )
}

fn cors(response: &mut Response, upload: Option<&Upload>) {
    let h = response.headers_mut();
    for (name, value) in [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-methods", "POST, PATCH, HEAD, OPTIONS"),
        (
            "access-control-allow-headers",
            "Tus-Resumable, Upload-Length, Upload-Metadata, Upload-Offset, Upload-Creator, Content-Type, X-Requested-With",
        ),
        ("access-control-expose-headers", EXPOSED),
        ("access-control-max-age", "86400"),
        ("tus-resumable", "1.0.0"),
        ("cache-control", "no-store"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    if let Some(upload) = upload {
        if let Ok(v) = HeaderValue::from_str(&upload.video_uid) {
            h.insert("stream-media-id", v);
        }
        if let Ok(v) = HeaderValue::from_str(&upload.received.to_string()) {
            h.insert("upload-offset", v);
        }
        if let Some(length) = upload.length
            && let Ok(v) = HeaderValue::from_str(&length.to_string())
        {
            h.insert("upload-length", v);
        }
        if let Ok(expires) = upload
            .expires_at
            .format(&time::format_description::well_known::Rfc2822)
            && let Ok(v) = HeaderValue::from_str(&expires)
        {
            h.insert("upload-expires", v);
        }
    }
}

fn answer(result: Result<Response, StreamError>, upload: Option<&Upload>) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    cors(&mut response, upload);
    response
}

async fn upload(
    State(state): State<AppStateRef>,
    Path(secret): Path<String>,
    method: Method,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Response {
    if method == Method::OPTIONS {
        let mut response = StatusCode::NO_CONTENT.into_response();
        let h = response.headers_mut();
        h.insert("tus-version", HeaderValue::from_static("1.0.0"));
        h.insert(
            "tus-extension",
            HeaderValue::from_static("creation,expiration"),
        );
        h.insert("tus-max-size", HeaderValue::from_static("30000000000"));
        cors(&mut response, None);
        return response;
    }
    let found = match lookup(&state, &secret).await {
        Ok(found) => found,
        Err(e) => return answer(Err(e), None),
    };
    match (method, found.kind.as_str()) {
        (Method::HEAD, "tus") => answer(Ok(StatusCode::OK.into_response()), Some(&found)),
        (Method::PATCH, "tus") => {
            let Ok(body) = axum::body::to_bytes(request.into_body(), core::MAX_CHUNK + 1).await
            else {
                return answer(
                    Err(StreamError::too_large(
                        "a chunk has at most 209,715,200 bytes",
                    )),
                    Some(&found),
                );
            };
            match patch(&state, found.clone(), &headers, body).await {
                Ok(done) => answer(Ok(StatusCode::NO_CONTENT.into_response()), Some(&done)),
                Err(e) => answer(Err(e), Some(&found)),
            }
        }
        (Method::POST, "post") => {
            let Ok(multipart) =
                <Multipart as axum::extract::FromRequest<_>>::from_request(request, &state).await
            else {
                return answer(
                    Err(StreamError::bad_request(
                        "send multipart/form-data with a file part",
                    )),
                    None,
                );
            };
            answer(post(&state, &found, multipart).await, None)
        }
        _ => answer(
            Err(StreamError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                10006,
                "this upload URL takes tus HEAD/PATCH or a multipart POST",
            )),
            None,
        ),
    }
}

async fn lookup(state: &AppStateRef, secret: &str) -> Result<Upload, StreamError> {
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StreamError::not_found("upload"));
    }
    let db = core::db(state)?;
    let upload = db
        .upload(&core::digest_hex(secret))
        .await?
        .filter(|u| u.expires_at > clock::now())
        .ok_or_else(|| StreamError::not_found("upload"))?;
    Ok(upload)
}

async fn patch(
    state: &AppStateRef,
    upload: Upload,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Upload, StreamError> {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/offset+octet-stream")
    {
        return Err(StreamError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            10006,
            "Content-Type must be application/offset+octet-stream",
        ));
    }
    let offset: i64 = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| StreamError::bad_request("Upload-Offset is required"))?;
    if offset != upload.received {
        return Err(StreamError::new(
            StatusCode::CONFLICT,
            10006,
            format!("Upload-Offset must be {}", upload.received),
        ));
    }
    if body.is_empty() {
        return Ok(upload);
    }
    let length = upload.length.unwrap_or(0);
    let size = i64::try_from(body.len()).unwrap_or(i64::MAX);
    let end = upload.received + size;
    if end > length {
        return Err(StreamError::bad_request(
            "the chunk goes beyond Upload-Length",
        ));
    }
    let last = end == length;
    let n = body.len();
    if !last
        && (!n.is_multiple_of(core::CHUNK_MULTIPLE)
            || n < core::MIN_CHUNK
            || upload.chunk.is_some_and(|c| c != size))
    {
        return Err(StreamError::bad_request(
            "every chunk but the last must have the same size, at least 5,242,880 bytes and a multiple of 256 KiB",
        ));
    }
    if last && upload.chunk.is_some_and(|c| size > c) {
        return Err(StreamError::bad_request(
            "the last chunk is larger than the others",
        ));
    }
    let db = core::db(state)?;
    let mut video = db
        .video(&upload.video_uid)
        .await?
        .filter(|v| v.state == vstate::PENDING_UPLOAD)
        .ok_or_else(|| StreamError::not_found("upload"))?;
    let (client, bucket) = core::bucket(state, upload.tenant).await?;
    let key = core::object_key(&upload.video_uid, "original");
    let mut next = upload.clone();
    if upload.received == 0 && last {
        client.put(&bucket, &key, None, body).await?;
    } else {
        let s3 = match &upload.s3_upload {
            Some(id) => id.clone(),
            None => client.create_upload(&bucket, &key, None).await?,
        };
        let number = u32::try_from(upload.parts.len() + 1).unwrap_or(u32::MAX);
        let etag = client.upload_part(&bucket, &key, &s3, number, body).await?;
        next.parts.push((number, etag));
        if last {
            client
                .complete_upload(&bucket, &key, &s3, &next.parts)
                .await?;
        }
        next.s3_upload = Some(s3);
    }
    next.received = end;
    if !last {
        next.chunk.get_or_insert(size);
    }
    if !db.advance_upload(&next, upload.received).await? {
        return Err(StreamError::new(
            StatusCode::CONFLICT,
            10006,
            "another request uploaded at this offset",
        ));
    }
    if last {
        db.delete_upload(&upload.id).await?;
        video.size = Some(length);
        core::jobs::queue_transcode(&db, &mut video).await?;
    }
    Ok(next)
}

async fn post(
    state: &AppStateRef,
    upload: &Upload,
    multipart: Multipart,
) -> Result<Response, StreamError> {
    let (bytes, content_type) = file_part(multipart, core::MAX_BASIC_UPLOAD).await?;
    let db = core::db(state)?;
    let mut video = db
        .video(&upload.video_uid)
        .await?
        .filter(|v| v.state == vstate::PENDING_UPLOAD)
        .ok_or_else(|| StreamError::not_found("upload"))?;
    // One-time: the URL stops working before the bytes are stored.
    db.delete_upload(&upload.id).await?;
    let (client, bucket) = core::bucket(state, upload.tenant).await?;
    video.size = i64::try_from(bytes.len()).ok();
    client
        .put(
            &bucket,
            &core::object_key(&video.uid, "original"),
            content_type.as_deref(),
            bytes,
        )
        .await?;
    core::jobs::queue_transcode(&db, &mut video).await?;
    Ok(ok(serde_json::json!({ "uid": video.uid })))
}
