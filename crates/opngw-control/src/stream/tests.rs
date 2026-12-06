use super::*;

#[test]
fn origins_match_like_cloudflare() {
    let allowed = vec!["example.com".to_owned(), "*.example.org".to_owned()];
    assert!(origin_allowed(&[], None));
    assert!(origin_allowed(&allowed, Some("https://example.com")));
    assert!(origin_allowed(
        &allowed,
        Some("https://example.com:8443/page")
    ));
    assert!(origin_allowed(&allowed, Some("https://a.example.org")));
    assert!(!origin_allowed(&allowed, Some("https://example.org")));
    assert!(!origin_allowed(&allowed, Some("https://evil.com")));
    assert!(!origin_allowed(&allowed, None));
    assert!(valid_origin("*.example.com"));
    assert!(valid_origin("localhost:3000"));
    assert!(!valid_origin("https://example.com"));
    assert!(!valid_origin(""));
}

#[test]
fn tus_metadata_is_read() {
    use base64::Engine as _;
    let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let meta = format!(
        "name {},requiresignedurls,maxdurationseconds {},allowedorigins {},filetype {}",
        b("clip.mp4"),
        b("600"),
        b("example.com,*.example.org"),
        b("video/mp4")
    );
    let params = VideoParams::from_tus(&meta).unwrap();
    assert_eq!(params.name.as_deref(), Some("clip.mp4"));
    assert_eq!(params.require_signed_urls, Some(true));
    assert_eq!(params.max_duration_seconds, Some(600));
    assert_eq!(params.allowed_origins.unwrap().len(), 2);
    assert!(VideoParams::from_tus(&format!("maxdurationseconds {}", b("0"))).is_err());
    assert!(VideoParams::from_tus("name !!!").is_err());
}

#[test]
fn json_params_are_validated_and_applied() {
    let body = serde_json::json!({
        "meta": {"name": "a"}, "creator": "c1", "requireSignedURLs": true,
        "thumbnailTimestampPct": 0.5, "watermark": {"uid": "w"}
    });
    let params = VideoParams::from_json(body.as_object().unwrap()).unwrap();
    let mut video = Video::new(Uuid::nil());
    params.apply(&mut video);
    assert_eq!(video.meta["name"], "a");
    assert_eq!(video.creator.as_deref(), Some("c1"));
    assert!(video.require_signed_urls);
    assert_eq!(video.watermark.as_deref(), Some("w"));
    let view = video.view("https://s.example", None);
    assert_eq!(view["status"]["state"], "pendingupload");
    assert_eq!(view["readyToStream"], false);
    assert_eq!(
        view["playback"]["hls"],
        format!("https://s.example/{}/manifest/video.m3u8", video.uid)
    );
    for bad in [
        serde_json::json!({"thumbnailTimestampPct": 2}),
        serde_json::json!({"creator": "x".repeat(65)}),
        serde_json::json!({"allowedOrigins": ["https://a.com"]}),
        serde_json::json!({"scheduledDeletion": "2000-01-01T00:00:00Z"}),
        serde_json::json!({"maxDurationSeconds": 40000}),
    ] {
        assert!(
            VideoParams::from_json(bad.as_object().unwrap()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn private_addresses_are_refused() {
    for ip in [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!public_address(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["1.1.1.1", "2606:4700::1111"] {
        assert!(public_address(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn bucket_names_are_valid_and_hidden() {
    let name = bucket_name(Uuid::max());
    assert!(name.len() <= 63 && name.starts_with("opngw-"));
}

/// `[hosting.stream] listen` needs a host; `job_ca` is read for the transcoders when it holds a
/// certificate (ADR-0131 addendum 2026-12-06).
#[tokio::test]
async fn the_stream_listener_needs_a_host_and_job_ca_is_read() {
    let listen: StreamConfig = toml::from_str("listen = \"0.0.0.0:8448\"").unwrap();
    assert!(listen.validate().unwrap_err().contains("listen needs host"));
    let host: StreamConfig = toml::from_str(
        "host = \"stream.example.com\"\nupstream = [\"control:8448\"]\nlisten = \"0.0.0.0:8448\"",
    )
    .unwrap();
    host.validate().unwrap();
    assert_eq!(host.listen.unwrap().port(), 8448);

    let dir = std::env::temp_dir().join(format!("opngw-job-ca-{}", new_uid()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca.pem"), pem).unwrap();
    std::fs::write(dir.join("empty.pem"), "").unwrap();
    let with = |file: &str| StreamConfig {
        job_ca: Some(dir.join(file)),
        ..StreamConfig::default()
    };
    assert_eq!(jobs::job_ca(&with("ca.pem")).await.as_deref(), Some(pem));
    assert_eq!(jobs::job_ca(&with("empty.pem")).await, None);
    assert_eq!(jobs::job_ca(&with("missing.pem")).await, None);
    assert_eq!(jobs::job_ca(&StreamConfig::default()).await, None);
    std::fs::remove_dir_all(&dir).unwrap();
}
