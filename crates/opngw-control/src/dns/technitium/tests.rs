//! The adapter against an in-memory fake of Technitium's API; the same scenarios run against a
//! real server in `tests/technitium.rs`.
#![allow(clippy::needless_pass_by_value, clippy::too_many_lines)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::Uri;
use axum::routing::post;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dns::{Client, ManagedMutationError, Provider, Settings, validate};

#[derive(Debug, Clone)]
struct Rec {
    name: String,
    kind: String,
    data: Value,
    comments: String,
    ttl: u64,
}

#[derive(Default)]
struct Fake {
    records: Vec<Rec>,
    uris: Vec<String>,
}

type Shared = Arc<Mutex<Fake>>;

const TOKEN: &str = "good-token";
const ZONES: [&str; 2] = ["example.com", "app.lab"];

fn ok(response: Value) -> axum::Json<Value> {
    axum::Json(json!({ "status": "ok", "response": response }))
}

fn error(message: &str) -> axum::Json<Value> {
    axum::Json(json!({ "status": "error", "errorMessage": message }))
}

fn data_of(kind: &str, form: &HashMap<String, String>, new: bool) -> Value {
    let get = |key: &str| {
        let key = if new {
            format!("new{}{}", key[..1].to_uppercase(), &key[1..])
        } else {
            key.to_owned()
        };
        form.get(&key).cloned().unwrap_or_default()
    };
    match kind {
        "A" | "AAAA" => json!({ "ipAddress": get("ipAddress") }),
        "CNAME" => json!({ "cname": form.get("cname").cloned().unwrap_or_default() }),
        "TXT" => json!({ "text": get("text"), "characterStrings": [get("text")] }),
        "MX" => json!({ "exchange": get("exchange"),
            "preference": get("preference").parse::<u64>().unwrap_or(0) }),
        _ => json!({}),
    }
}

fn same_value(kind: &str, a: &Value, b: &Value) -> bool {
    kind == "CNAME" || a == b
}

fn view(r: &Rec) -> Value {
    json!({ "name": r.name, "type": r.kind, "ttl": r.ttl, "rData": r.data,
        "comments": r.comments, "disabled": false })
}

async fn zones(State(fake): State<Shared>, uri: Uri, body: String) -> axum::Json<Value> {
    let form = parse(&fake, &uri, &body);
    if form.get("token").map(String::as_str) != Some(TOKEN) {
        return axum::Json(json!({ "status": "invalid-token", "errorMessage": "Invalid token." }));
    }
    let zones: Vec<Value> = ZONES
        .iter()
        .map(|z| json!({ "name": z, "type": "Primary", "disabled": false }))
        .chain([json!({ "name": "copy.example.com", "type": "Secondary", "disabled": false })])
        .collect();
    ok(json!({ "zones": zones }))
}

fn parse(fake: &Shared, uri: &Uri, body: &str) -> HashMap<String, String> {
    fake.lock().unwrap().uris.push(uri.to_string());
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

async fn records(
    State(fake): State<Shared>,
    Path(op): Path<String>,
    uri: Uri,
    body: String,
) -> axum::Json<Value> {
    let form = parse(&fake, &uri, &body);
    if form.get("token").map(String::as_str) != Some(TOKEN) {
        return axum::Json(json!({ "status": "invalid-token", "errorMessage": "Invalid token." }));
    }
    let zone = form.get("zone").cloned().unwrap_or_default();
    let domain = form.get("domain").cloned().unwrap_or_default();
    if !ZONES.contains(&zone.as_str()) || !(domain == zone || domain.ends_with(&format!(".{zone}")))
    {
        return error("The domain name does not belong to the zone");
    }
    let kind = form.get("type").cloned().unwrap_or_default();
    let mut fake = fake.lock().unwrap();
    let position = |fake: &Fake, data: &Value| {
        fake.records.iter().position(|r| {
            r.name.eq_ignore_ascii_case(&domain)
                && r.kind == kind
                && same_value(&kind, &r.data, data)
        })
    };
    match op.as_str() {
        "get" => {
            let list: Vec<Value> = fake
                .records
                .iter()
                .filter(|r| r.name.eq_ignore_ascii_case(&domain))
                .map(view)
                .collect();
            ok(json!({ "records": list }))
        }
        "add" => {
            let data = data_of(&kind, &form, false);
            if position(&fake, &data).is_some() {
                return error("Cannot add record: record already exists.");
            }
            let rec = Rec {
                name: domain,
                kind,
                data,
                comments: form.get("comments").cloned().unwrap_or_default(),
                ttl: form.get("ttl").and_then(|t| t.parse().ok()).unwrap_or(3600),
            };
            let added = view(&rec);
            fake.records.push(rec);
            ok(json!({ "addedRecord": added }))
        }
        "update" => {
            let old = data_of(&kind, &form, false);
            let Some(i) = position(&fake, &old) else {
                return error("Cannot update record: no such record exists.");
            };
            let data = if kind == "CNAME" {
                old
            } else {
                data_of(&kind, &form, true)
            };
            let rec = &mut fake.records[i];
            rec.data = data;
            rec.comments = form.get("comments").cloned().unwrap_or_default();
            rec.ttl = form.get("ttl").and_then(|t| t.parse().ok()).unwrap_or(3600);
            ok(json!({ "updatedRecord": view(rec) }))
        }
        "delete" => {
            let data = data_of(&kind, &form, false);
            let Some(i) = position(&fake, &data) else {
                return error("Cannot delete record: no such record exists.");
            };
            fake.records.remove(i);
            ok(json!({}))
        }
        _ => error("unknown call"),
    }
}

async fn start() -> (String, Shared) {
    let fake: Shared = Arc::default();
    let app = Router::new()
        .route("/api/zones/list", post(zones))
        .route("/api/zones/records/{op}", post(records))
        .with_state(Arc::clone(&fake));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), fake)
}

fn seed(fake: &Shared, name: &str, kind: &str, data: Value, comments: &str) {
    fake.lock().unwrap().records.push(Rec {
        name: name.into(),
        kind: kind.into(),
        data,
        comments: comments.into(),
        ttl: 300,
    });
}

fn provider(url: &str, token: &str) -> Provider {
    let settings = Settings {
        url: Some(format!("{url}/")),
        propagation_seconds: 0,
    };
    Provider::new(
        "technitium",
        &settings,
        token.into(),
        "",
        &[format!("{url}/")],
    )
    .unwrap()
}

#[test]
fn urls_must_be_allowed_by_the_operator() {
    let settings = |url: &str| Settings {
        url: Some(url.into()),
        propagation_seconds: 30,
    };
    let allowed = vec!["http://10.0.0.10:5380/".to_owned()];
    assert!(
        validate(
            "technitium",
            &settings("http://10.0.0.10:5380"),
            &[],
            &allowed
        )
        .is_ok()
    );
    assert!(
        validate(
            "technitium",
            &settings("http://10.0.0.10:5380/"),
            &[],
            &allowed
        )
        .is_ok()
    );
    for bad in [
        "http://10.0.0.10:53800",
        "http://10.0.0.11:5380",
        "http://user:pw@10.0.0.10:5380",
        "http://10.0.0.10:5380/?token=x",
        "file:///etc/passwd",
    ] {
        assert!(
            validate("technitium", &settings(bad), &[], &allowed).is_err(),
            "{bad}"
        );
    }
    // A webhook prefix does not allow a Technitium server, and the other way round.
    assert!(
        validate(
            "technitium",
            &settings("http://10.0.0.10:5380"),
            &allowed,
            &[]
        )
        .is_err()
    );
    assert!(validate("webhook", &settings("http://10.0.0.10:5380"), &[], &allowed).is_err());
    let none = Settings {
        url: None,
        propagation_seconds: 30,
    };
    assert!(validate("technitium", &none, &[], &allowed).is_err());
    // Removing the prefix later stops existing providers.
    assert!(
        Provider::new(
            "technitium",
            &settings("http://10.0.0.10:5380"),
            "t".into(),
            "",
            &[]
        )
        .is_err()
    );
}

#[tokio::test]
async fn managed_records_are_created_once_and_only_owned_ones_change() {
    let (url, fake) = start().await;
    let provider = provider(&url, TOKEN);
    let client = Client::default();
    seed(
        &fake,
        "taken.example.com",
        "A",
        json!({ "ipAddress": "198.51.100.7" }),
        "",
    );
    seed(
        &fake,
        "Mail.example.com",
        "MX",
        json!({ "exchange": "mx.example.net", "preference": 5 }),
        "",
    );

    assert_eq!(
        provider
            .zone_for_name(&client, "a.b.example.com")
            .await
            .unwrap(),
        "example.com"
    );
    assert_eq!(
        provider.zone_for_name(&client, "x.app.lab.").await.unwrap(),
        "app.lab"
    );
    // A secondary zone is a read-only copy: the primary above it is used.
    assert_eq!(
        provider
            .zone_for_name(&client, "x.copy.example.com")
            .await
            .unwrap(),
        "example.com"
    );
    assert!(
        provider
            .zone_for_name(&client, "example.org")
            .await
            .is_err()
    );

    // Create, and a retry with the same operation finds the record instead of adding a copy.
    let op = Uuid::now_v7();
    let (zone, id) = provider
        .ensure_managed_record(&client, "web.example.com", "A", "192.0.2.10", op)
        .await
        .unwrap();
    assert_eq!(zone, "example.com");
    assert_eq!(id, format!("A-{op}"));
    let again = provider
        .ensure_managed_record(&client, "web.example.com", "A", "192.0.2.10", op)
        .await
        .unwrap();
    assert_eq!(again, (zone.clone(), id.clone()));
    let listed = provider
        .records_at(&client, "web.example.com")
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_deref(), Some(id.as_str()));
    assert_eq!(
        listed[0].comment.as_deref(),
        Some(format!("opngw-managed:{op}").as_str())
    );

    // Foreign records are never taken over: other content at the name, or a CNAME.
    assert!(
        provider
            .ensure_managed_record(
                &client,
                "taken.example.com",
                "A",
                "192.0.2.11",
                Uuid::now_v7()
            )
            .await
            .is_err()
    );
    let foreign = provider
        .records_at(&client, "taken.example.com")
        .await
        .unwrap();
    assert_eq!(foreign[0].id, None, "unmarked records have no ID");
    // An MX keeps its priority; listing matches names case-insensitively.
    let mx_op = Uuid::now_v7();
    let (_, mx_id) = provider
        .ensure_managed_record_with_priority(
            &client,
            "bounce.example.com",
            "MX",
            "feedback.example.net",
            Some(10),
            mx_op,
        )
        .await
        .unwrap();
    assert_eq!(
        provider
            .records_at(&client, "mail.example.com")
            .await
            .unwrap()
            .len(),
        1
    );

    // Update through the recorded ID; the MX priority survives.
    provider
        .mutate_managed_record(
            &client,
            "bounce.example.com",
            "MX",
            "feedback.example.net",
            Some("feedback2.example.net"),
            mx_op,
            "example.com",
            &mx_id,
        )
        .await
        .unwrap();
    {
        let state = fake.lock().unwrap();
        let mx = state
            .records
            .iter()
            .find(|r| r.name == "bounce.example.com")
            .unwrap();
        assert_eq!(mx.data["exchange"], "feedback2.example.net");
        assert_eq!(mx.data["preference"], 10);
        assert_eq!(mx.comments, format!("opngw-managed:{mx_op}"));
    }
    provider
        .mutate_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.10",
            Some("192.0.2.20"),
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();
    // A second identical update is a no-op (recognizes the completed change).
    provider
        .mutate_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.10",
            Some("192.0.2.20"),
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();

    // Changed outside opngw: neither updated nor deleted.
    fake.lock()
        .unwrap()
        .records
        .iter_mut()
        .find(|r| r.name == "web.example.com")
        .unwrap()
        .data = json!({ "ipAddress": "203.0.113.1" });
    assert!(matches!(
        provider
            .mutate_managed_record(
                &client,
                "web.example.com",
                "A",
                "192.0.2.20",
                None,
                op,
                &zone,
                &id
            )
            .await,
        Err(ManagedMutationError::Conflict)
    ));
    fake.lock()
        .unwrap()
        .records
        .iter_mut()
        .find(|r| r.name == "web.example.com")
        .unwrap()
        .data = json!({ "ipAddress": "192.0.2.20" });
    // A wrong zone, a forged ID or another operation's marker is a conflict.
    for (zone_id, record_id, operation) in [
        ("other.example", id.as_str(), op),
        ("example.com", "A-00000000-0000-0000-0000-000000000000", op),
        ("example.com", id.as_str(), Uuid::now_v7()),
        ("../x", id.as_str(), op),
    ] {
        assert!(
            matches!(
                provider
                    .mutate_managed_record(
                        &client,
                        "web.example.com",
                        "A",
                        "192.0.2.20",
                        None,
                        operation,
                        zone_id,
                        record_id
                    )
                    .await,
                Err(ManagedMutationError::Conflict)
            ),
            "{zone_id} {record_id}"
        );
    }
    // A foreign comment that only looks like ours on another record is not enough.
    seed(
        &fake,
        "web.example.com",
        "TXT",
        json!({ "text": "foreign", "characterStrings": ["foreign"] }),
        "hand-made",
    );
    provider
        .mutate_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.20",
            None,
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();
    // Already gone: a retried delete succeeds; the foreign record stays.
    provider
        .mutate_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.20",
            None,
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();
    let left: Vec<String> = fake
        .lock()
        .unwrap()
        .records
        .iter()
        .map(|r| format!("{} {}", r.name, r.kind))
        .collect();
    assert_eq!(
        left,
        [
            "taken.example.com A",
            "Mail.example.com MX",
            "bounce.example.com MX",
            "web.example.com TXT"
        ]
    );

    // The token travels in the form body, never in the URL.
    assert!(
        fake.lock()
            .unwrap()
            .uris
            .iter()
            .all(|u| !u.contains("token"))
    );
}

#[tokio::test]
async fn dns01_records_are_added_and_removed_by_value_and_marker() {
    let (url, fake) = start().await;
    let provider = provider(&url, TOKEN);
    let client = Client::default();
    // A wildcard and its base name validate at the same name with two values.
    let fqdn = "_acme-challenge.app.lab.";
    let first = provider.present(&client, fqdn, "value-1").await.unwrap();
    let second = provider.present(&client, fqdn, "value-2").await.unwrap();
    assert!(first.starts_with("app.lab/TXT-"));
    assert_ne!(first, second);
    // A retry of the same value finds its record.
    assert_eq!(
        provider.present(&client, fqdn, "value-1").await.unwrap(),
        first
    );
    seed(
        &fake,
        "_acme-challenge.app.lab",
        "TXT",
        json!({ "text": "manual", "characterStrings": ["manual"] }),
        "",
    );
    provider
        .cleanup(&client, fqdn, "value-1", &first)
        .await
        .unwrap();
    // A reference with the wrong value deletes nothing.
    provider
        .cleanup(&client, fqdn, "manual", &second)
        .await
        .unwrap();
    let left: Vec<Value> = fake
        .lock()
        .unwrap()
        .records
        .iter()
        .map(|r| r.data["text"].clone())
        .collect();
    assert_eq!(left, [json!("value-2"), json!("manual")]);
    provider
        .cleanup(&client, fqdn, "value-2", &second)
        .await
        .unwrap();
    provider
        .cleanup(&client, fqdn, "value-2", &second)
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().records.len(), 1);
    assert!(
        provider
            .cleanup(&client, fqdn, "x", "../etc/TXT-1")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn errors_never_contain_the_token() {
    let (url, _fake) = start().await;
    let provider = provider(&url, "secret-wrong-token");
    let client = Client::default();
    let error = provider
        .records_at(&client, "a.example.com")
        .await
        .unwrap_err();
    assert!(error.contains("invalid or expired"), "{error}");
    assert!(!error.contains("secret-wrong-token"));
}
