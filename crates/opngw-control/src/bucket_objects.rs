//! Objects of a tenant's buckets as the console and the command line tool browse them
//! (ADR-0105). The control plane speaks S3 to the storage nodes at `[hosting] backup_endpoint`
//! with the tenant's console key: an access key derived from the installation's seed, handed to
//! the storage nodes with every tenant that has buckets, so it works without waiting for a new
//! key to arrive.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use opngw_storage::sigv4;
use serde::Serialize;
use utoipa::ToSchema;

/// Largest listing or error response read into memory.
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
/// Most objects a usage count walks through; beyond it the count says it is incomplete.
pub const MAX_USAGE_OBJECTS: usize = 100_000;
/// Longest lifetime of a presigned link.
pub const MAX_LINK_SECONDS: u64 = 3600;

/// An object of a listing.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BucketObjectEntry {
    pub key: String,
    pub size: u64,
    pub etag: String,
    /// RFC 3339.
    pub last_modified: String,
}

/// A page of a bucket's objects below a prefix; deeper keys are folded into folders.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BucketListing {
    /// Prefixes ending in `/` that hold further objects.
    pub folders: Vec<String>,
    pub objects: Vec<BucketObjectEntry>,
    /// Passed back as `token` for the next page; none: this was the last page.
    pub next_token: Option<String>,
}

/// An object's metadata.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BucketObjectInfo {
    pub key: String,
    pub size: u64,
    pub etag: String,
    /// RFC 7231 date as the storage node sends it.
    pub last_modified: String,
    pub content_type: String,
    /// Stored headers (`cache-control`, `content-disposition`, …) and `x-amz-meta-*` values.
    pub headers: BTreeMap<String, String>,
}

/// Objects and bytes of a bucket.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
pub struct BucketUsage {
    pub objects: u64,
    pub bytes: u64,
    /// False when the bucket holds more objects than one count walks through; the numbers are
    /// then a lower bound.
    pub complete: bool,
}

/// Why an S3 call failed.
#[derive(Debug, thiserror::Error)]
pub enum ObjectError {
    #[error("no such object")]
    NotFound,
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Unreachable(String),
}

impl ObjectError {
    /// Whether the storage node does not hold the bucket (yet: a new bucket reaches the storage
    /// node through its watch stream, a moment after the control plane created it).
    #[must_use]
    pub fn no_such_bucket(&self) -> bool {
        matches!(self, Self::Refused(message) if message.starts_with("NoSuchBucket"))
    }
}

/// A client of the object storage with one tenant's console key.
#[derive(Debug, Clone)]
pub struct BucketClient {
    endpoint: String,
    host: String,
    access_key: String,
    secret: String,
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl BucketClient {
    /// A client for `endpoint` (`http(s)://host[:port]`).
    ///
    /// # Errors
    ///
    /// The endpoint is not an `http(s)` URL with a host.
    pub fn new(endpoint: &str, access_key: String, secret: String) -> Result<Self, String> {
        let uri: hyper::Uri = endpoint
            .parse()
            .map_err(|_| format!("invalid endpoint {endpoint}"))?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) {
            return Err(format!("the endpoint {endpoint} is not http(s)"));
        }
        let host = uri
            .authority()
            .ok_or_else(|| format!("the endpoint {endpoint} has no host"))?
            .to_string();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            host,
            access_key,
            secret,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    fn path(bucket: &str, key: &str) -> String {
        if key.is_empty() {
            format!("/{bucket}")
        } else {
            format!("/{bucket}/{}", sigv4::uri_encode(key.as_bytes(), false))
        }
    }

    /// Sends a signed request with `extra` headers (not signed, as S3 allows).
    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &str,
        extra: &[(&str, &str)],
        body: Bytes,
    ) -> Result<hyper::Response<hyper::body::Incoming>, ObjectError> {
        let now = sigv4::format_datetime(time::OffsetDateTime::now_utc());
        let payload =
            opngw_storage::hex(ring::digest::digest(&ring::digest::SHA256, &body).as_ref());
        let mut headers = hyper::HeaderMap::new();
        let value = |v: &str| {
            v.parse::<hyper::header::HeaderValue>()
                .map_err(|e| ObjectError::Refused(e.to_string()))
        };
        headers.insert(hyper::header::HOST, value(&self.host)?);
        headers.insert("x-amz-content-sha256", value(&payload)?);
        headers.insert("x-amz-date", value(&now)?);
        let authorization = sigv4::Signer::new(&self.secret, &now, "auto").authorization(
            &self.access_key,
            &sigv4::Request {
                method: &method,
                path,
                query,
                headers: &headers,
            },
            "host;x-amz-content-sha256;x-amz-date",
        );
        let uri = if query.is_empty() {
            format!("{}{path}", self.endpoint)
        } else {
            format!("{}{path}?{query}", self.endpoint)
        };
        let mut request = hyper::Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let request = request
            .header(hyper::header::AUTHORIZATION, authorization)
            .body(Full::new(body))
            .map_err(|e| ObjectError::Refused(e.to_string()))?;
        tokio::time::timeout(
            std::time::Duration::from_secs(300),
            self.client.request(request),
        )
        .await
        .map_err(|_| ObjectError::Unreachable("the object storage did not answer in time".into()))?
        .map_err(|e| ObjectError::Unreachable(e.to_string()))
    }

    /// Sends a request and reads the whole answer; a failure status is an error.
    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &str,
        extra: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(hyper::HeaderMap, Bytes), ObjectError> {
        let response = self.send(method, path, query, extra, body).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| ObjectError::Unreachable(e.to_string()))?
            .to_bytes();
        if status.is_success() {
            return Ok((headers, bytes));
        }
        Err(failure(status, &bytes))
    }

    /// Objects and folders directly below `prefix` (with `/` as delimiter), up to `limit`.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn list(
        &self,
        bucket: &str,
        prefix: &str,
        token: Option<&str>,
        limit: u32,
        recursive: bool,
    ) -> Result<BucketListing, ObjectError> {
        let mut query = String::new();
        if let Some(token) = token {
            let _ = write!(
                query,
                "continuation-token={}&",
                sigv4::uri_encode(token.as_bytes(), true)
            );
        }
        if !recursive {
            query.push_str("delimiter=%2F&");
        }
        let _ = write!(
            query,
            "list-type=2&max-keys={limit}&prefix={}",
            sigv4::uri_encode(prefix.as_bytes(), true)
        );
        let (_, body) = self
            .call(
                Method::GET,
                &Self::path(bucket, ""),
                &query,
                &[],
                Bytes::new(),
            )
            .await?;
        let page = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid listing".into()))?;
        let folders = page
            .all("CommonPrefixes")
            .filter_map(|p| p.text_of("Prefix").map(str::to_owned))
            .collect();
        let objects = page
            .all("Contents")
            .filter_map(|c| {
                Some(BucketObjectEntry {
                    key: c.text_of("Key")?.to_owned(),
                    size: c.text_of("Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                    etag: c.text_of("ETag").unwrap_or("").trim_matches('"').to_owned(),
                    last_modified: c.text_of("LastModified").unwrap_or("").to_owned(),
                })
            })
            .collect();
        let next_token = (page.text_of("IsTruncated") == Some("true"))
            .then(|| page.text_of("NextContinuationToken").map(str::to_owned))
            .flatten();
        Ok(BucketListing {
            folders,
            objects,
            next_token,
        })
    }

    /// Objects of a bucket in key order after `after` (all of them, no folders), up to `limit`.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn list_after(
        &self,
        bucket: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<BucketListing, ObjectError> {
        let mut query = format!("list-type=2&max-keys={limit}");
        if let Some(after) = after {
            let _ = write!(
                query,
                "&start-after={}",
                sigv4::uri_encode(after.as_bytes(), true)
            );
        }
        let (_, body) = self
            .call(
                Method::GET,
                &Self::path(bucket, ""),
                &query,
                &[],
                Bytes::new(),
            )
            .await?;
        let page = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid listing".into()))?;
        let objects = page
            .all("Contents")
            .filter_map(|c| {
                Some(BucketObjectEntry {
                    key: c.text_of("Key")?.to_owned(),
                    size: c.text_of("Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                    etag: c.text_of("ETag").unwrap_or("").trim_matches('"').to_owned(),
                    last_modified: c.text_of("LastModified").unwrap_or("").to_owned(),
                })
            })
            .collect();
        let next_token = (page.text_of("IsTruncated") == Some("true")).then(String::new);
        Ok(BucketListing {
            folders: Vec::new(),
            objects,
            next_token,
        })
    }

    /// Copies an object into another bucket on the storage node (`CopyObject`, its content type
    /// and metadata along); `false` when the source is gone meanwhile.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn copy(&self, source: &str, key: &str, target: &str) -> Result<bool, ObjectError> {
        let from = Self::path(source, key);
        match self
            .call(
                Method::PUT,
                &Self::path(target, key),
                "",
                &[("x-amz-copy-source", &from)],
                Bytes::new(),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(ObjectError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Counts a bucket's objects and bytes (up to [`MAX_USAGE_OBJECTS`] objects).
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn usage(&self, bucket: &str) -> Result<BucketUsage, ObjectError> {
        let mut usage = BucketUsage {
            objects: 0,
            bytes: 0,
            complete: true,
        };
        let mut token: Option<String> = None;
        let mut seen = 0usize;
        loop {
            let page = self.list(bucket, "", token.as_deref(), 1000, true).await?;
            seen += page.objects.len();
            for object in &page.objects {
                usage.objects += 1;
                usage.bytes += object.size;
            }
            match page.next_token {
                Some(next) if seen < MAX_USAGE_OBJECTS => token = Some(next),
                Some(_) => {
                    usage.complete = false;
                    break;
                }
                None => break,
            }
        }
        Ok(usage)
    }

    /// An object's metadata; none if it does not exist.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn head(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Option<BucketObjectInfo>, ObjectError> {
        let headers = match self
            .call(
                Method::HEAD,
                &Self::path(bucket, key),
                "",
                &[],
                Bytes::new(),
            )
            .await
        {
            Ok((headers, _)) => headers,
            Err(ObjectError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let text = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        let stored = headers
            .iter()
            .filter(|(name, _)| {
                let name = name.as_str();
                name.starts_with("x-amz-meta-")
                    || matches!(
                        name,
                        "cache-control"
                            | "content-disposition"
                            | "content-encoding"
                            | "content-language"
                            | "expires"
                    )
            })
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
            .collect();
        Ok(Some(BucketObjectInfo {
            key: key.to_owned(),
            size: text("content-length").parse().unwrap_or(0),
            etag: text("etag").trim_matches('"').to_owned(),
            last_modified: text("last-modified"),
            content_type: text("content-type"),
            headers: stored,
        }))
    }

    /// The object's content, streamed; none if it does not exist.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn get(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Option<hyper::Response<hyper::body::Incoming>>, ObjectError> {
        let response = self
            .send(Method::GET, &Self::path(bucket, key), "", &[], Bytes::new())
            .await?;
        match response.status() {
            StatusCode::OK => Ok(Some(response)),
            StatusCode::NOT_FOUND => Ok(None),
            status => {
                let body = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE)
                    .collect()
                    .await
                    .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                Err(failure(status, &body))
            }
        }
    }

    /// Stores an object in one request.
    ///
    /// # Errors
    ///
    /// The object storage refused (e.g. the quota is exhausted) or is not reachable.
    pub async fn put(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<String, ObjectError> {
        let extra: Vec<(&str, &str)> =
            content_type.map_or_else(Vec::new, |t| vec![("content-type", t)]);
        let (headers, _) = self
            .call(Method::PUT, &Self::path(bucket, key), "", &extra, body)
            .await?;
        Ok(etag(&headers))
    }

    /// Starts a multipart upload; returns its id.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn create_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<&str>,
    ) -> Result<String, ObjectError> {
        let extra: Vec<(&str, &str)> =
            content_type.map_or_else(Vec::new, |t| vec![("content-type", t)]);
        let (_, body) = self
            .call(
                Method::POST,
                &Self::path(bucket, key),
                "uploads=",
                &extra,
                Bytes::new(),
            )
            .await?;
        let xml = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid answer".into()))?;
        xml.text_of("UploadId")
            .map(str::to_owned)
            .ok_or_else(|| ObjectError::Unreachable("no upload id".into()))
    }

    /// Stores part `number` of an upload; returns its `ETag`.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload: &str,
        number: u32,
        body: Bytes,
    ) -> Result<String, ObjectError> {
        let query = format!(
            "partNumber={number}&uploadId={}",
            sigv4::uri_encode(upload.as_bytes(), true)
        );
        let (headers, _) = self
            .call(Method::PUT, &Self::path(bucket, key), &query, &[], body)
            .await?;
        Ok(etag(&headers))
    }

    /// Completes an upload from its parts (number and `ETag`, in order).
    ///
    /// # Errors
    ///
    /// The object storage refused (e.g. a part is missing or too small) or is not reachable.
    pub async fn complete_upload(
        &self,
        bucket: &str,
        key: &str,
        upload: &str,
        parts: &[(u32, String)],
    ) -> Result<String, ObjectError> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (number, etag) in parts {
            let _ = write!(
                xml,
                "<Part><PartNumber>{number}</PartNumber><ETag>\"{}\"</ETag></Part>",
                opngw_storage::xml::escape(etag.trim_matches('"'))
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        let query = format!("uploadId={}", sigv4::uri_encode(upload.as_bytes(), true));
        let (_, body) = self
            .call(
                Method::POST,
                &Self::path(bucket, key),
                &query,
                &[],
                Bytes::from(xml),
            )
            .await?;
        let answer = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid answer".into()))?;
        if answer.text_of("Code").is_some() {
            return Err(ObjectError::Refused(
                answer.text_of("Message").unwrap_or("refused").to_owned(),
            ));
        }
        Ok(answer
            .text_of("ETag")
            .unwrap_or("")
            .trim_matches('"')
            .to_owned())
    }

    /// Abandons an upload and its parts.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn abort_upload(
        &self,
        bucket: &str,
        key: &str,
        upload: &str,
    ) -> Result<(), ObjectError> {
        let query = format!("uploadId={}", sigv4::uri_encode(upload.as_bytes(), true));
        match self
            .call(
                Method::DELETE,
                &Self::path(bucket, key),
                &query,
                &[],
                Bytes::new(),
            )
            .await
        {
            Ok(_) | Err(ObjectError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Removes an object (removing a missing object succeeds, as in S3).
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn delete(&self, bucket: &str, key: &str) -> Result<(), ObjectError> {
        match self
            .call(
                Method::DELETE,
                &Self::path(bucket, key),
                "",
                &[],
                Bytes::new(),
            )
            .await
        {
            Ok(_) | Err(ObjectError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn etag(headers: &hyper::HeaderMap) -> String {
    headers
        .get(hyper::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim_matches('"')
        .to_owned()
}

/// The S3 error of a failed answer.
fn failure(status: StatusCode, body: &[u8]) -> ObjectError {
    if status == StatusCode::NOT_FOUND {
        let code = opngw_storage::xml::parse(body)
            .ok()
            .and_then(|e| e.text_of("Code").map(str::to_owned));
        // A missing bucket is not a missing object.
        if code.as_deref() != Some("NoSuchBucket") {
            return ObjectError::NotFound;
        }
    }
    let message = opngw_storage::xml::parse(body)
        .ok()
        .and_then(|e| {
            let code = e.text_of("Code")?.to_owned();
            Some(match e.text_of("Message") {
                Some(message) => format!("{code}: {message}"),
                None => code,
            })
        })
        .unwrap_or_else(|| format!("the object storage answered {status}"));
    ObjectError::Refused(message)
}

/// A presigned GET of an object at the public S3 endpoint, valid for `seconds`.
#[must_use]
pub fn presign(
    public_endpoint: &str,
    access_key: &str,
    secret: &str,
    bucket: &str,
    key: &str,
    seconds: u64,
) -> Option<String> {
    presign_method(
        public_endpoint,
        &Method::GET,
        (access_key, secret),
        (bucket, key),
        seconds.clamp(1, MAX_LINK_SECONDS),
    )
}

/// A presigned request (`method`) for an object at the public S3 endpoint, valid for `seconds`
/// (at most 7 days, the `SigV4` limit): the signed URLs of bucket policies (ADR-0127 addendum).
#[must_use]
pub fn presign_method(
    public_endpoint: &str,
    method: &Method,
    (access_key, secret): (&str, &str),
    (bucket, key): (&str, &str),
    seconds: u64,
) -> Option<String> {
    let uri: hyper::Uri = public_endpoint.parse().ok()?;
    let host = uri.authority()?.to_string();
    let path = BucketClient::path(bucket, key);
    let mut headers = hyper::HeaderMap::new();
    headers.insert(hyper::header::HOST, host.parse().ok()?);
    let now = sigv4::format_datetime(time::OffsetDateTime::now_utc());
    let query = sigv4::Signer::new(secret, &now, "auto").presign(
        access_key,
        &sigv4::Request {
            method,
            path: &path,
            query: "",
            headers: &headers,
        },
        seconds.clamp(1, u64::from(crate::bucket_policy::MAX_SIGNED_SECONDS)),
    );
    Some(format!(
        "{}{path}?{query}",
        public_endpoint.trim_end_matches('/')
    ))
}

/// Whether `key` is an object key the browser accepts: 1–1024 bytes, no control characters.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    (1..=1024).contains(&key.len()) && !key.chars().any(char::is_control)
}

/// A lifecycle rule as the API takes and shows it (the subset the storage engine applies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LifecycleRule {
    /// Name of the rule (up to 255 characters).
    #[serde(default)]
    pub id: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Keys the rule applies to; empty: every key.
    #[serde(default)]
    pub prefix: String,
    /// Delete objects this many days after they were written (behind a delete marker with
    /// versioning).
    #[serde(default)]
    pub expiration_days: Option<u32>,
    /// Remove noncurrent versions this many days after they were replaced.
    #[serde(default)]
    pub noncurrent_days: Option<u32>,
    /// Abort multipart uploads this many days after they started.
    #[serde(default)]
    pub abort_upload_days: Option<u32>,
}

const fn enabled() -> bool {
    true
}

impl BucketClient {
    /// The bucket's versioning: `Enabled`, `Suspended` or none (never enabled).
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn versioning(&self, bucket: &str) -> Result<Option<String>, ObjectError> {
        let (_, body) = self
            .call(
                Method::GET,
                &Self::path(bucket, ""),
                "versioning=",
                &[],
                Bytes::new(),
            )
            .await?;
        let xml = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid answer".into()))?;
        Ok(xml.text_of("Status").map(str::to_owned))
    }

    /// Enables or suspends versioning.
    ///
    /// # Errors
    ///
    /// The object storage refused (a storage node before versioning) or is not reachable.
    pub async fn set_versioning(&self, bucket: &str, enabled: bool) -> Result<(), ObjectError> {
        let body = format!(
            "<VersioningConfiguration><Status>{}</Status></VersioningConfiguration>",
            if enabled { "Enabled" } else { "Suspended" }
        );
        self.call(
            Method::PUT,
            &Self::path(bucket, ""),
            "versioning=",
            &[],
            Bytes::from(body),
        )
        .await
        .map(|_| ())
    }

    /// The bucket's lifecycle rules.
    ///
    /// # Errors
    ///
    /// The object storage refused or is not reachable.
    pub async fn lifecycle(&self, bucket: &str) -> Result<Vec<LifecycleRule>, ObjectError> {
        let body = match self
            .call(
                Method::GET,
                &Self::path(bucket, ""),
                "lifecycle=",
                &[],
                Bytes::new(),
            )
            .await
        {
            Ok((_, body)) => body,
            Err(ObjectError::NotFound) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let xml = opngw_storage::xml::parse(&body)
            .map_err(|_| ObjectError::Unreachable("invalid answer".into()))?;
        let days = |rule: &opngw_storage::xml::Element, parent: &str, name: &str| {
            rule.child(parent)
                .and_then(|p| p.text_of(name))
                .and_then(|d| d.parse().ok())
        };
        Ok(xml
            .all("Rule")
            .map(|rule| LifecycleRule {
                id: rule.text_of("ID").unwrap_or("").to_owned(),
                enabled: rule.text_of("Status") == Some("Enabled"),
                prefix: rule
                    .child("Filter")
                    .and_then(|f| f.text_of("Prefix"))
                    .or_else(|| rule.text_of("Prefix"))
                    .unwrap_or("")
                    .to_owned(),
                expiration_days: days(rule, "Expiration", "Days"),
                noncurrent_days: days(rule, "NoncurrentVersionExpiration", "NoncurrentDays"),
                abort_upload_days: days(
                    rule,
                    "AbortIncompleteMultipartUpload",
                    "DaysAfterInitiation",
                ),
            })
            .collect())
    }

    /// Replaces the bucket's lifecycle rules; none removes them.
    ///
    /// # Errors
    ///
    /// The object storage refused (a storage node before lifecycle rules) or is not reachable.
    pub async fn set_lifecycle(
        &self,
        bucket: &str,
        rules: &[LifecycleRule],
    ) -> Result<(), ObjectError> {
        if rules.is_empty() {
            return match self
                .call(
                    Method::DELETE,
                    &Self::path(bucket, ""),
                    "lifecycle=",
                    &[],
                    Bytes::new(),
                )
                .await
            {
                Ok(_) | Err(ObjectError::NotFound) => Ok(()),
                Err(error) => Err(error),
            };
        }
        let escape = opngw_storage::xml::escape;
        let mut xml = String::from("<LifecycleConfiguration>");
        for rule in rules {
            let _ = write!(
                xml,
                "<Rule><ID>{}</ID><Filter><Prefix>{}</Prefix></Filter><Status>{}</Status>",
                escape(&rule.id),
                escape(&rule.prefix),
                if rule.enabled { "Enabled" } else { "Disabled" }
            );
            if let Some(days) = rule.expiration_days {
                let _ = write!(xml, "<Expiration><Days>{days}</Days></Expiration>");
            }
            if let Some(days) = rule.noncurrent_days {
                let _ = write!(
                    xml,
                    "<NoncurrentVersionExpiration><NoncurrentDays>{days}</NoncurrentDays></NoncurrentVersionExpiration>"
                );
            }
            if let Some(days) = rule.abort_upload_days {
                let _ = write!(
                    xml,
                    "<AbortIncompleteMultipartUpload><DaysAfterInitiation>{days}</DaysAfterInitiation></AbortIncompleteMultipartUpload>"
                );
            }
            xml.push_str("</Rule>");
        }
        xml.push_str("</LifecycleConfiguration>");
        self.call(
            Method::PUT,
            &Self::path(bucket, ""),
            "lifecycle=",
            &[],
            Bytes::from(xml),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_bucket_is_told_apart_from_a_missing_object() {
        let bucket = failure(
            StatusCode::NOT_FOUND,
            b"<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>",
        );
        assert!(bucket.no_such_bucket(), "{bucket:?}");
        let object = failure(
            StatusCode::NOT_FOUND,
            b"<Error><Code>NoSuchKey</Code></Error>",
        );
        assert!(matches!(object, ObjectError::NotFound));
        assert!(!object.no_such_bucket());
        assert!(!ObjectError::Refused("AccessDenied".into()).no_such_bucket());
    }
}
