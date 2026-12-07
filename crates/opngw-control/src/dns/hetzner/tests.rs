//! The adapter against an in-memory mock of the Hetzner Cloud DNS API (zones, record sets and
//! actions). Tests against Hetzner itself are skipped by decision (ADR-0168).
#![allow(clippy::needless_pass_by_value, clippy::too_many_lines)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{format_txt, relative};
use crate::dns::{
    Client, HETZNER_API, ManagedMutationError, Provider, Settings, rdata, txt_content, validate,
};

const TOKEN: &str = "hetzner-secret-token";

#[derive(Debug, Clone)]
struct Set {
    name: String,
    kind: String,
    records: Vec<(String, String)>,
}

#[derive(Default)]
struct Fake {
    sets: Vec<Set>,
    log: Vec<String>,
    /// Statuses answered instead of the next requests.
    fail: VecDeque<u16>,
    actions: u64,
}

type Shared = Arc<Mutex<Fake>>;

/// Logs the request, answers an injected failure or a missing token.
fn gate(fake: &Shared, headers: &HeaderMap, line: String) -> Option<Response> {
    let mut fake = fake.lock().unwrap();
    fake.log.push(line);
    if let Some(status) = fake.fail.pop_front() {
        let code = if status == 429 {
            "rate_limit_exceeded"
        } else {
            "server_error"
        };
        return Some(
            (
                StatusCode::from_u16(status).unwrap(),
                [("retry-after", "1")],
                axum::Json(json!({ "error": { "code": code, "message": "try later" } })),
            )
                .into_response(),
        );
    }
    let bearer = format!("Bearer {TOKEN}");
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(bearer.as_str()) {
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "error": { "code": "unauthorized", "message": "no" } })),
            )
                .into_response(),
        );
    }
    None
}

/// A running action; `GET /actions/{id}` reports it finished.
fn action(fake: &mut Fake) -> Value {
    fake.actions += 1;
    json!({ "id": fake.actions, "status": "running", "command": "x", "progress": 0 })
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({ "error": { "code": "not_found", "message": "no such rrset" } })),
    )
        .into_response()
}

fn view(set: &Set) -> Value {
    let records: Vec<Value> = set
        .records
        .iter()
        .map(|(value, comment)| json!({ "value": value, "comment": comment }))
        .collect();
    json!({ "id": format!("{}/{}", set.name, set.kind), "name": set.name, "type": set.kind,
        "ttl": 60, "labels": {}, "protection": { "change": false }, "records": records,
        "zone": 1 })
}

async fn zones(
    State(fake): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let name = query.get("name").cloned().unwrap_or_default();
    if let Some(refused) = gate(&fake, &headers, format!("zone? {name}")) {
        return refused;
    }
    let zones = match name.as_str() {
        "example.com" => json!([{ "id": 1, "name": "example.com", "mode": "primary" }]),
        "copy.example.com" => {
            json!([{ "id": 2, "name": "copy.example.com", "mode": "secondary" }])
        }
        _ => json!([]),
    };
    axum::Json(json!({ "zones": zones })).into_response()
}

async fn list(
    State(fake): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let name = query.get("name").cloned().unwrap_or_default();
    if let Some(refused) = gate(&fake, &headers, format!("list {zone} {name}")) {
        return refused;
    }
    if zone != "example.com" {
        return not_found();
    }
    let fake = fake.lock().unwrap();
    let sets: Vec<Value> = fake
        .sets
        .iter()
        .filter(|set| set.name == name)
        .map(view)
        .collect();
    axum::Json(json!({ "rrsets": sets })).into_response()
}

fn records_of(body: &Value) -> Vec<(String, String)> {
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["value"].as_str().unwrap().to_owned(),
                r["comment"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

async fn create(
    State(fake): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    let (name, kind) = (
        body["name"].as_str().unwrap().to_owned(),
        body["type"].as_str().unwrap().to_owned(),
    );
    if let Some(refused) = gate(&fake, &headers, format!("create {zone} {name} {kind}")) {
        return refused;
    }
    let mut fake = fake.lock().unwrap();
    if fake.sets.iter().any(|s| s.name == name && s.kind == kind) {
        return (
            StatusCode::CONFLICT,
            axum::Json(json!({ "error": { "code": "uniqueness_error", "message": "exists" } })),
        )
            .into_response();
    }
    let set = Set {
        name,
        kind,
        records: records_of(&body),
    };
    let rrset = view(&set);
    fake.sets.push(set);
    let action = action(&mut fake);
    axum::Json(json!({ "rrset": rrset, "action": action })).into_response()
}

async fn change(
    State(fake): State<Shared>,
    headers: HeaderMap,
    Path((zone, name, kind, op)): Path<(String, String, String, String)>,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    if let Some(refused) = gate(&fake, &headers, format!("{op} {zone} {name} {kind}")) {
        return refused;
    }
    let mut fake = fake.lock().unwrap();
    let Some(i) = fake
        .sets
        .iter()
        .position(|s| s.name == name && s.kind == kind)
    else {
        return not_found();
    };
    let given = records_of(&body);
    match op.as_str() {
        "add_records" => {
            for record in given {
                if fake.sets[i].records.iter().any(|(v, _)| *v == record.0) {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        axum::Json(json!({ "error": { "code": "invalid_input",
                            "message": "duplicate" } })),
                    )
                        .into_response();
                }
                fake.sets[i].records.push(record);
            }
        }
        "remove_records" => {
            fake.sets[i]
                .records
                .retain(|(v, _)| !given.iter().any(|(g, _)| g == v));
            if fake.sets[i].records.is_empty() {
                fake.sets.remove(i);
            }
        }
        "set_records" => fake.sets[i].records = given,
        _ => return not_found(),
    }
    let action = action(&mut fake);
    axum::Json(json!({ "action": action })).into_response()
}

async fn poll(State(fake): State<Shared>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    if let Some(refused) = gate(&fake, &headers, format!("action {id}")) {
        return refused;
    }
    axum::Json(json!({ "action": { "id": id, "status": "success", "progress": 100 } }))
        .into_response()
}

async fn start() -> (Provider, Shared) {
    let fake: Shared = Arc::default();
    let app = Router::new()
        .route("/zones", get(zones))
        .route("/zones/{zone}/rrsets", get(list).post(create))
        .route(
            "/zones/{zone}/rrsets/{name}/{kind}/actions/{op}",
            post(change),
        )
        .route("/actions/{id}", get(poll))
        .with_state(Arc::clone(&fake));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let provider = Provider::Hetzner {
        api: format!("http://{addr}"),
        token: TOKEN.into(),
    };
    (provider, fake)
}

fn seed(fake: &Shared, name: &str, kind: &str, records: &[(&str, &str)]) {
    fake.lock().unwrap().sets.push(Set {
        name: name.into(),
        kind: kind.into(),
        records: records
            .iter()
            .map(|(v, c)| ((*v).to_owned(), (*c).to_owned()))
            .collect(),
    });
}

fn set(fake: &Shared, name: &str, kind: &str) -> Option<Vec<(String, String)>> {
    fake.lock()
        .unwrap()
        .sets
        .iter()
        .find(|s| s.name == name && s.kind == kind)
        .map(|s| s.records.clone())
}

fn log(fake: &Shared) -> Vec<String> {
    std::mem::take(&mut fake.lock().unwrap().log)
}

#[test]
fn kind_names_and_txt_values() {
    let none = Settings {
        url: None,
        propagation_seconds: 30,
    };
    assert!(validate("hetzner", &none, &[], &[]).is_ok());
    let with_url = Settings {
        url: Some("https://dns.hetzner.com".into()),
        propagation_seconds: 30,
    };
    assert!(validate("hetzner", &with_url, &[], &[]).is_err());
    assert!(crate::dns::manages_records("hetzner"));
    match Provider::new("hetzner", &none, "t".into(), "", &[]).unwrap() {
        Provider::Hetzner { api, token } => {
            assert_eq!(api, HETZNER_API);
            assert_eq!(token, "t");
        }
        other => panic!("unexpected provider {other:?}"),
    }

    assert_eq!(relative("example.com", "example.com").as_deref(), Some("@"));
    assert_eq!(
        relative("_acme-challenge.a.example.com", "example.com").as_deref(),
        Some("_acme-challenge.a")
    );
    assert_eq!(relative("badexample.com", "example.com"), None);
    assert_eq!(relative("example.org", "example.com"), None);

    assert_eq!(format_txt("v=spf1 -all"), "\"v=spf1 -all\"");
    assert_eq!(format_txt(r#"a"b\c"#), r#""a\"b\\c""#);
    let long: String = (b'a'..=b'z').cycle().take(600).map(char::from).collect();
    let formatted = format_txt(&long);
    assert_eq!(
        formatted.matches("\" \"").count(),
        2,
        "three character-strings"
    );
    assert_eq!(txt_content(&formatted), long);
    assert_eq!(txt_content(&format_txt(r#"a"b\c"#)), r#"a"b\c"#);
}

#[tokio::test]
async fn zones_are_found_by_walking_up_the_name() {
    let (provider, fake) = start().await;
    let client = Client::default();
    assert_eq!(
        provider
            .zone_for_name(&client, "a.b.example.com.")
            .await
            .unwrap(),
        "example.com"
    );
    assert_eq!(
        log(&fake),
        [
            "zone? a.b.example.com",
            "zone? b.example.com",
            "zone? example.com"
        ]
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
}

#[tokio::test]
async fn managed_values_are_created_once_and_only_owned_ones_change() {
    let (provider, fake) = start().await;
    let client = Client::default();
    seed(
        &fake,
        "txt",
        "TXT",
        &[("\"foreign value\"", "made by hand")],
    );
    seed(&fake, "taken", "A", &[("198.51.100.7", "")]);

    // A new record set, through an action that is polled until it finishes.
    let op = Uuid::now_v7();
    let (zone, id) = provider
        .ensure_managed_record(&client, "web.example.com", "A", "192.0.2.10", op)
        .await
        .unwrap();
    assert_eq!(zone, "example.com");
    assert_eq!(id, format!("A-{op}"));
    assert_eq!(
        set(&fake, "web", "A").unwrap(),
        [("192.0.2.10".to_owned(), format!("opngw-managed:{op}"))]
    );
    let calls = log(&fake);
    assert!(calls.contains(&"create example.com web A".to_owned()));
    assert!(calls.contains(&"action 1".to_owned()), "{calls:?}");

    // A retry with the same operation finds the value instead of adding a copy.
    let again = provider
        .ensure_managed_record(&client, "web.example.com", "A", "192.0.2.10", op)
        .await
        .unwrap();
    assert_eq!(again, (zone.clone(), id.clone()));
    assert_eq!(set(&fake, "web", "A").unwrap().len(), 1);
    assert!(!log(&fake).iter().any(|call| call.starts_with("create")));

    // A foreign address is never overwritten.
    assert!(
        provider
            .ensure_managed_record(
                &client,
                "taken.example.com",
                "A",
                "192.0.2.10",
                Uuid::now_v7()
            )
            .await
            .is_err()
    );

    // A TXT value joins the foreign value of its set, which stays untouched.
    let txt_op = Uuid::now_v7();
    let value = rdata::Value::Txt("opngw text".into());
    let (_, txt_id) = provider
        .ensure_record(&client, "txt.example.com", &value, txt_op)
        .await
        .unwrap();
    assert_eq!(txt_id, format!("TXT-{txt_op}"));
    assert_eq!(
        set(&fake, "txt", "TXT").unwrap(),
        [
            ("\"foreign value\"".to_owned(), "made by hand".to_owned()),
            (
                "\"opngw text\"".to_owned(),
                format!("opngw-managed:{txt_op}")
            ),
        ]
    );
    assert!(log(&fake).contains(&"add_records example.com txt TXT".to_owned()));
    let records = provider
        .records_at(&client, "txt.example.com")
        .await
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .any(|r| r.content == "opngw text" && r.id.as_deref() == Some(txt_id.as_str()))
    );
    assert!(
        records
            .iter()
            .any(|r| r.content == "foreign value" && r.id.is_none())
    );

    // Update: alone in its set, the value is replaced in one step.
    provider
        .mutate_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.10",
            Some("192.0.2.11"),
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();
    assert_eq!(
        set(&fake, "web", "A").unwrap(),
        [("192.0.2.11".to_owned(), format!("opngw-managed:{op}"))]
    );
    assert!(log(&fake).contains(&"set_records example.com web A".to_owned()));

    // Update next to a foreign value: add the new value, remove the old one, keep the foreign.
    provider
        .mutate_managed_record(
            &client,
            "txt.example.com",
            "TXT",
            "opngw text",
            Some("opngw text two"),
            txt_op,
            &zone,
            &txt_id,
        )
        .await
        .unwrap();
    assert_eq!(
        set(&fake, "txt", "TXT").unwrap(),
        [
            ("\"foreign value\"".to_owned(), "made by hand".to_owned()),
            (
                "\"opngw text two\"".to_owned(),
                format!("opngw-managed:{txt_op}")
            ),
        ]
    );

    // A stale old value is a conflict; an operation that is not the marker's too.
    assert!(matches!(
        provider
            .mutate_managed_record(
                &client,
                "txt.example.com",
                "TXT",
                "something else",
                None,
                txt_op,
                &zone,
                &txt_id,
            )
            .await,
        Err(ManagedMutationError::Conflict)
    ));
    assert!(matches!(
        provider
            .mutate_managed_record(
                &client,
                "txt.example.com",
                "TXT",
                "opngw text two",
                None,
                Uuid::now_v7(),
                &zone,
                &txt_id,
            )
            .await,
        Err(ManagedMutationError::Conflict)
    ));

    // Delete removes only opngw's value.
    provider
        .mutate_managed_record(
            &client,
            "txt.example.com",
            "TXT",
            "opngw text two",
            None,
            txt_op,
            &zone,
            &txt_id,
        )
        .await
        .unwrap();
    assert_eq!(
        set(&fake, "txt", "TXT").unwrap(),
        [("\"foreign value\"".to_owned(), "made by hand".to_owned())]
    );
    assert!(log(&fake).contains(&"remove_records example.com txt TXT".to_owned()));

    // Deleting the last value removes the set; a repeated delete is done already.
    for _ in 0..2 {
        provider
            .mutate_managed_record(
                &client,
                "web.example.com",
                "A",
                "192.0.2.11",
                None,
                op,
                &zone,
                &id,
            )
            .await
            .unwrap();
    }
    assert!(set(&fake, "web", "A").is_none());
    assert_eq!(
        set(&fake, "taken", "A").unwrap(),
        [("198.51.100.7".to_owned(), String::new())]
    );
}

#[tokio::test]
async fn long_txt_values_round_trip_in_character_strings() {
    let (provider, fake) = start().await;
    let client = Client::default();
    let long: String = (b'a'..=b'z').cycle().take(600).map(char::from).collect();
    let op = Uuid::now_v7();
    provider
        .ensure_record(
            &client,
            "long.example.com",
            &rdata::Value::Txt(long.clone()),
            op,
        )
        .await
        .unwrap();
    let stored = set(&fake, "long", "TXT").unwrap();
    assert_eq!(stored[0].0, format_txt(&long));
    assert_eq!(stored[0].0.matches("\" \"").count(), 2);
    let records = provider
        .records_at(&client, "long.example.com")
        .await
        .unwrap();
    assert_eq!(records[0].content, long);
    // A retry recognizes the chunked value.
    provider
        .ensure_record(&client, "long.example.com", &rdata::Value::Txt(long), op)
        .await
        .unwrap();
    assert_eq!(set(&fake, "long", "TXT").unwrap().len(), 1);
}

#[tokio::test]
async fn dns01_values_are_added_and_removed_by_marker_and_value() {
    let (provider, fake) = start().await;
    let client = Client::default();
    seed(
        &fake,
        "_acme-challenge.api",
        "TXT",
        &[("\"other-challenge\"", "")],
    );
    let fqdn = "_acme-challenge.api.example.com.";
    let reference = provider.present(&client, fqdn, "v4lue").await.unwrap();
    assert!(reference.starts_with("example.com/TXT-"));
    // A retry after a lost answer finds its own value.
    assert_eq!(
        provider.present(&client, fqdn, "v4lue").await.unwrap(),
        reference
    );
    assert_eq!(set(&fake, "_acme-challenge.api", "TXT").unwrap().len(), 2);
    provider
        .cleanup(&client, fqdn, "v4lue", &reference)
        .await
        .unwrap();
    assert_eq!(
        set(&fake, "_acme-challenge.api", "TXT").unwrap(),
        [("\"other-challenge\"".to_owned(), String::new())]
    );
    // Cleaning up twice is harmless.
    provider
        .cleanup(&client, fqdn, "v4lue", &reference)
        .await
        .unwrap();
}

#[tokio::test]
async fn rate_limits_are_retried_and_server_errors_fail_without_secrets() {
    let (provider, fake) = start().await;
    let client = Client::default();

    // 429, then the answer.
    fake.lock().unwrap().fail.push_back(429);
    assert_eq!(
        provider
            .zone_for_name(&client, "example.com")
            .await
            .unwrap(),
        "example.com"
    );
    assert_eq!(log(&fake), ["zone? example.com", "zone? example.com"]);

    // 500 on every attempt: three retries, then a message with the status and the code only.
    fake.lock().unwrap().fail.extend([500; 10]);
    let error = provider
        .zone_for_name(&client, "example.com")
        .await
        .unwrap_err();
    assert_eq!(log(&fake).len(), 4);
    assert!(error.contains("500"), "{error}");
    assert!(error.contains("server_error"), "{error}");
    assert!(!error.contains(TOKEN), "{error}");
    fake.lock().unwrap().fail.clear();

    // A wrong token: no retry, and the token is not in the message.
    let wrong = Provider::Hetzner {
        api: match &provider {
            Provider::Hetzner { api, .. } => api.clone(),
            _ => unreachable!(),
        },
        token: "wrong-secret-token".into(),
    };
    let error = wrong
        .ensure_managed_record(
            &client,
            "web.example.com",
            "A",
            "192.0.2.10",
            Uuid::now_v7(),
        )
        .await
        .unwrap_err();
    assert!(
        error.contains("401") && error.contains("unauthorized"),
        "{error}"
    );
    assert!(!error.contains("wrong-secret-token") && !error.contains("192.0.2.10"));
    assert_eq!(log(&fake).len(), 1);
}
