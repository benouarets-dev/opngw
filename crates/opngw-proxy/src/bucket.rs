//! Public buckets (ADR-0127): a host whose route names a bucket serves `GET` and `HEAD` of its
//! objects to anyone. The gateway refuses everything else itself (other methods, the listing at
//! `/`, query strings) and signs what it forwards with the bucket's read-only key (`SigV4`, header
//! form, `UNSIGNED-PAYLOAD`), so the storage nodes see an ordinary signed request.

use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method};
use opngw_core::config::PublicBucketConfig;
use ring::{digest, hmac};

/// The region every opngw storage node accepts.
const REGION: &str = "auto";
const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
const SIGNED_HEADERS: &str = "host;x-amz-content-sha256;x-amz-date";

/// A compiled public bucket of a route.
#[derive(Debug, Clone)]
pub struct PublicBucket {
    name: String,
    access_key: String,
    secret_id: String,
    tls13: bool,
    /// Readable key prefixes (ADR-0127 addendum); empty: every key.
    prefixes: Vec<String>,
}

/// Why a public bucket request is answered by the gateway itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Only `GET` and `HEAD` (405).
    Method,
    /// `/` would list the bucket (404).
    Listing,
    /// The client does not offer the host's minimum TLS version (403).
    TlsVersion,
    /// The key is outside the bucket policy's public prefixes (404, like a missing object).
    NotPublic,
}

impl PublicBucket {
    /// Checks and compiles a route's bucket.
    ///
    /// # Errors
    ///
    /// Returns a message for an invalid name, key id, secret id or TLS version.
    pub fn new(config: &PublicBucketConfig) -> Result<Self, String> {
        let name_ok = (3..=63).contains(&config.name.len())
            && config
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            return Err(format!("invalid bucket name {:?}", config.name));
        }
        if config.access_key.is_empty()
            || config.access_key.len() > 64
            || !config.access_key.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid access key id".into());
        }
        if config.secret_id.is_empty()
            || config.secret_id.len() > 64
            || !config.secret_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid secret id".into());
        }
        let tls13 = match config.min_tls.as_deref() {
            None | Some("1.2") => false,
            Some("1.3") => true,
            Some(other) => return Err(format!("unknown minimum TLS version {other:?}")),
        };
        if config.prefixes.len() > 100
            || config
                .prefixes
                .iter()
                .any(|p| p.is_empty() || p.len() > 1024 || p.chars().any(char::is_control))
        {
            return Err("invalid public prefixes".into());
        }
        Ok(Self {
            name: config.name.clone(),
            access_key: config.access_key.clone(),
            secret_id: config.secret_id.clone(),
            tls13,
            prefixes: config.prefixes.clone(),
        })
    }

    /// Id of the read key's secret.
    #[must_use]
    pub fn secret_id(&self) -> &str {
        &self.secret_id
    }

    /// Whether the request may reach the bucket: an object (`path` other than `/`) read with
    /// `GET` or `HEAD`, over a TLS version the host accepts. `ja4` is the client hello's
    /// fingerprint when the gateway terminated the client's TLS.
    ///
    /// # Errors
    ///
    /// Returns why the gateway answers itself.
    pub fn admit(&self, method: &Method, path: &str, ja4: Option<&str>) -> Result<(), Refusal> {
        if self.tls13 && ja4.is_some_and(|ja4| !offers_tls13(ja4)) {
            return Err(Refusal::TlsVersion);
        }
        if method != Method::GET && method != Method::HEAD {
            return Err(Refusal::Method);
        }
        let key = path.strip_prefix('/').unwrap_or(path);
        if key.is_empty() {
            return Err(Refusal::Listing);
        }
        if !self.prefixes.is_empty() {
            // The key as the storage engine sees it (percent-decoded).
            let key = percent_decode(key);
            if !self.prefixes.iter().any(|p| key.starts_with(p.as_bytes())) {
                return Err(Refusal::NotPublic);
            }
        }
        Ok(())
    }

    /// Prepares the upstream request for the object at `path` (as the client sent it): removes
    /// the client's credentials and `x-amz-*` headers, signs `/<bucket><path>` with the read
    /// key at `datetime` (`YYYYMMDDTHHMMSSZ`) and returns the path to forward (without query).
    /// `headers` must already carry the `Host` the storage nodes will see.
    #[must_use]
    pub fn sign(
        &self,
        method: &Method,
        path: &str,
        headers: &mut HeaderMap,
        secret: &str,
        datetime: &str,
    ) -> String {
        let canonical_path = format!("/{}{}", self.name, uri_encode(&percent_decode(path), false));
        let amz: Vec<HeaderName> = headers
            .keys()
            .filter(|name| name.as_str().starts_with("x-amz-"))
            .cloned()
            .collect();
        for name in amz {
            headers.remove(name);
        }
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::COOKIE);
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_static(UNSIGNED),
        );
        if let Ok(value) = HeaderValue::from_str(datetime) {
            headers.insert(HeaderName::from_static("x-amz-date"), value);
        }
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let canonical = format!(
            "{method}\n{canonical_path}\n\nhost:{host}\nx-amz-content-sha256:{UNSIGNED}\n\
             x-amz-date:{datetime}\n\n{SIGNED_HEADERS}\n{UNSIGNED}"
        );
        let date = datetime.get(..8).unwrap_or_default();
        let scope = format!("{date}/{REGION}/s3/aws4_request");
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}",
            hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
        );
        let mut key = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, format!("AWS4{secret}").as_bytes()),
            date.as_bytes(),
        );
        for part in [REGION, "s3", "aws4_request"] {
            key = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, key.as_ref()),
                part.as_bytes(),
            );
        }
        let signature = hex(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, key.as_ref()),
            to_sign.as_bytes(),
        )
        .as_ref());
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={SIGNED_HEADERS}, \
             Signature={signature}",
            self.access_key
        );
        if let Ok(value) = HeaderValue::from_str(&authorization) {
            headers.insert(header::AUTHORIZATION, value);
        }
        canonical_path
    }
}

/// `YYYYMMDDTHHMMSSZ` of a Unix time in seconds.
#[must_use]
pub fn amz_datetime(unix: u64) -> String {
    let time = time::OffsetDateTime::from_unix_timestamp(i64::try_from(unix).unwrap_or(0))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

/// Whether a `JA4` fingerprint (`t13d…`, `q13…`) offers TLS 1.3.
fn offers_tls13(ja4: &str) -> bool {
    ja4.get(1..3).is_some_and(|version| version == "13")
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Decodes `%XX` escapes; anything else stays as it is.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        if let Some(byte) = escaped {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// S3's URI encoding: unreserved characters stay, `/` stays unless `encode_slash`, the rest
/// becomes `%XX` (upper case).
fn uri_encode(bytes: &[u8], encode_slash: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b'/' && !encode_slash {
            out.push('/');
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket(min_tls: Option<&str>) -> PublicBucket {
        PublicBucket::new(&PublicBucketConfig {
            name: "assets".into(),
            access_key: "OGWPABCDEFGHJKLMNPQR".into(),
            secret_id: "0a".repeat(16),
            min_tls: min_tls.map(str::to_owned),
            prefixes: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn only_public_prefixes_are_readable() {
        let b = PublicBucket::new(&PublicBucketConfig {
            name: "assets".into(),
            access_key: "OGWPABCDEFGHJKLMNPQR".into(),
            secret_id: "0a".repeat(16),
            min_tls: None,
            prefixes: vec!["public/".into(), "img/a b/".into()],
        })
        .unwrap();
        assert_eq!(b.admit(&Method::GET, "/public/a.txt", None), Ok(()));
        assert_eq!(b.admit(&Method::GET, "/img/a%20b/c.png", None), Ok(()));
        assert_eq!(
            b.admit(&Method::GET, "/private/a.txt", None),
            Err(Refusal::NotPublic)
        );
        // Encoded slashes and dots do not escape the prefix: the engine sees the decoded key.
        assert_eq!(b.admit(&Method::GET, "/publi%63/x", None), Ok(()));
        assert_eq!(
            b.admit(&Method::GET, "/xpublic/a", None),
            Err(Refusal::NotPublic)
        );
        assert_eq!(b.admit(&Method::GET, "/", None), Err(Refusal::Listing));
    }

    #[test]
    fn only_reads_of_objects_pass() {
        let b = bucket(None);
        assert_eq!(b.admit(&Method::GET, "/a.txt", None), Ok(()));
        assert_eq!(b.admit(&Method::HEAD, "/dir/a.txt", None), Ok(()));
        assert_eq!(b.admit(&Method::GET, "/", None), Err(Refusal::Listing));
        assert_eq!(b.admit(&Method::GET, "", None), Err(Refusal::Listing));
        for method in [Method::PUT, Method::POST, Method::DELETE, Method::OPTIONS] {
            assert_eq!(b.admit(&method, "/a.txt", None), Err(Refusal::Method));
        }
    }

    #[test]
    fn minimum_tls_reads_the_client_hello() {
        let b = bucket(Some("1.3"));
        assert_eq!(
            b.admit(
                &Method::GET,
                "/a",
                Some("t12d1516h2_8daaf6152771_e5627efa2ab1")
            ),
            Err(Refusal::TlsVersion)
        );
        assert_eq!(
            b.admit(
                &Method::GET,
                "/a",
                Some("t13d1516h2_8daaf6152771_e5627efa2ab1")
            ),
            Ok(())
        );
        // Not terminated here (behind an edge): not checked.
        assert_eq!(b.admit(&Method::GET, "/a", None), Ok(()));
        assert_eq!(
            bucket(Some("1.2")).admit(&Method::GET, "/a", Some("t12d")),
            Ok(())
        );
        assert!(
            PublicBucket::new(&PublicBucketConfig {
                name: "assets".into(),
                access_key: "OGWP1".into(),
                secret_id: "ab".into(),
                min_tls: Some("1.0".into()),
                prefixes: Vec::new(),
            })
            .is_err()
        );
    }

    #[test]
    fn signatures_verify_at_the_storage_engine() {
        let b = bucket(None);
        let datetime = amz_datetime(1_764_000_000);
        assert_eq!(datetime.len(), 16);
        for path in [
            "/a.txt",
            "/dir/n%C3%A4me%20with%20spaces.txt",
            "/x+y(1)!.bin",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("pub.example.com"));
            headers.insert("x-amz-security-token", HeaderValue::from_static("injected"));
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
            headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-1"));
            let upstream = b.sign(&Method::GET, path, &mut headers, "s3cr3t", &datetime);
            assert!(upstream.starts_with("/assets/"));
            assert!(headers.get("x-amz-security-token").is_none());
            assert!(headers.get(header::RANGE).is_some());
            let request = opngw_storage::sigv4::Request {
                method: &Method::GET,
                path: &upstream,
                query: "",
                headers: &headers,
            };
            let now = time::OffsetDateTime::from_unix_timestamp(1_764_000_000).unwrap();
            let verified = opngw_storage::sigv4::verify(&request, now, &|id| {
                (id == "OGWPABCDEFGHJKLMNPQR").then(|| "s3cr3t".to_owned())
            })
            .unwrap();
            assert_eq!(verified.access_key, "OGWPABCDEFGHJKLMNPQR");
            // The engine decodes the same key the client asked for.
            assert_eq!(
                String::from_utf8(opngw_storage::sigv4::percent_decode(&upstream)).unwrap(),
                format!(
                    "/assets{}",
                    String::from_utf8(percent_decode(path)).unwrap()
                )
            );
        }
    }
}
