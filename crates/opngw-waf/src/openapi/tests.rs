use http::HeaderMap;
use serde_json::json;

use super::*;

fn spec() -> Spec {
    Spec::compile(&json!({
        "openapi": "3.1.0",
        "info": { "title": "Shop", "version": "1" },
        "paths": {
            "/users/{id}": {
                "parameters": [{ "name": "id", "in": "path", "required": true,
                                 "schema": { "type": "integer", "minimum": 1 } }],
                "get": {
                    "parameters": [
                        { "name": "fields", "in": "query", "schema": { "type": "array", "items": { "enum": ["name", "email"] } } },
                        { "name": "X-Tenant", "in": "header", "required": true, "schema": { "type": "string", "pattern": "^[a-z]+$" } }
                    ]
                },
                "delete": {}
            },
            "/users/me": { "get": {} },
            "/orders": {
                "get": { "parameters": [{ "$ref": "#/components/parameters/limit" }] },
                "post": {
                    "requestBody": { "$ref": "#/components/requestBodies/order" }
                }
            }
        },
        "components": {
            "parameters": {
                "limit": { "name": "limit", "in": "query", "schema": { "type": "integer", "maximum": 100 } }
            },
            "requestBodies": {
                "order": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Order" } } }
                }
            },
            "schemas": {
                "Order": {
                    "type": "object",
                    "required": ["items"],
                    "additionalProperties": false,
                    "properties": {
                        "note": { "type": ["string", "null"], "maxLength": 20 },
                        "items": { "type": "array", "minItems": 1, "items": { "$ref": "#/components/schemas/Item" } },
                        "gift": { "$ref": "#/components/schemas/Order" }
                    }
                },
                "Item": {
                    "type": "object",
                    "required": ["sku", "qty"],
                    "properties": {
                        "sku": { "type": "string", "pattern": "^[A-Z]-[0-9]+$" },
                        "qty": { "type": "integer", "minimum": 1, "exclusiveMaximum": 100 }
                    }
                }
            }
        }
    }))
    .unwrap()
}

fn check(method: &str, target: &str, headers: &[(&'static str, &str)]) -> Vec<String> {
    let mut map = HeaderMap::new();
    for (n, v) in headers {
        map.insert(*n, v.parse().unwrap());
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let spec = spec();
    let matched = spec.check(&Request {
        method,
        path,
        version: None,
        query,
        headers: &map,
    });
    matched
        .violations
        .iter()
        .map(|v| format!("{}@{}", v.check, v.location))
        .collect()
}

#[test]
fn paths_methods_and_parameters() {
    let tenant = [("x-tenant", "acme")];
    assert_eq!(
        check("GET", "/users/42?fields=name,email", &tenant),
        Vec::<String>::new()
    );
    assert_eq!(
        check("GET", "/users/me", &[]),
        Vec::<String>::new(),
        "literal path wins"
    );
    assert_eq!(check("GET", "/users/0", &tenant), ["path@path:id"]);
    assert_eq!(check("GET", "/users/abc", &tenant), ["path@path:id"]);
    assert_eq!(check("GET", "/users/42", &[]), ["header@header:x-tenant"]);
    assert_eq!(
        check("GET", "/users/42", &[("x-tenant", "ACME")]),
        ["header@header:x-tenant"]
    );
    assert_eq!(
        check("GET", "/users/42?fields=password", &tenant),
        ["query@arg:fields"]
    );
    assert_eq!(check("PUT", "/users/42", &tenant), ["method@method"]);
    assert_eq!(check("GET", "/admin", &[]), ["path@path"]);
    assert_eq!(check("GET", "/orders?limit=500", &[]), ["query@arg:limit"]);
    assert_eq!(
        check("GET", "/orders?limit=5&other=1", &[]),
        Vec::<String>::new()
    );
}

fn body(content_type: Option<&str>, body: &str) -> Vec<String> {
    let spec = spec();
    let headers = HeaderMap::new();
    let matched = spec.check(&Request {
        method: "POST",
        path: "/orders",
        version: None,
        query: "",
        headers: &headers,
    });
    assert!(matched.wants_body());
    spec.check_body(&matched, content_type, body.as_bytes())
        .iter()
        .map(|v| format!("{}@{}", v.check, v.location))
        .collect()
}

#[test]
fn json_bodies_against_their_schema() {
    let json = Some("application/json; charset=utf-8");
    assert_eq!(
        body(json, r#"{"items":[{"sku":"A-1","qty":2}],"note":null}"#),
        Vec::<String>::new()
    );
    // Recursive schema through $ref.
    assert_eq!(
        body(
            json,
            r#"{"items":[{"sku":"A-1","qty":2}],"gift":{"items":[{"sku":"B-2","qty":1}]}}"#
        ),
        Vec::<String>::new()
    );
    assert_eq!(body(json, r#"{"items":[]}"#), ["body@body/items"]);
    assert_eq!(body(json, r#"{"note":"x"}"#), ["body@body/items"]);
    assert_eq!(
        body(json, r#"{"items":[{"sku":"a1","qty":100}],"admin":true}"#),
        // Members in key order (JSON objects are parsed sorted).
        [
            "body@body/admin",
            "body@body/items/0/qty",
            "body@body/items/0/sku"
        ]
    );
    assert_eq!(body(json, "{"), ["body@body"]);
    assert_eq!(body(json, ""), ["body@body"]);
    assert_eq!(
        body(Some("text/plain"), "x"),
        ["content_type@header:content-type"]
    );
}

#[test]
fn rejects_unusable_documents() {
    let err = |doc: serde_json::Value| Spec::compile(&doc).unwrap_err().to_string();
    assert!(err(json!({ "swagger": "2.0" })).contains("OpenAPI 3"));
    assert!(err(json!({ "openapi": "3.0.3" })).contains("no paths"));
    assert!(
        err(json!({ "openapi": "3.0.3", "paths": { "/a": { "get": { "parameters": [{ "$ref": "#/nope" }] } } } }))
            .contains("not found")
    );
    assert!(
        err(
            json!({ "openapi": "3.0.3", "paths": { "/a": { "post": { "requestBody": { "content": {
            "application/json": { "schema": { "type": "string", "pattern": "(" } } } } } } } })
        )
        .contains("/pattern")
    );
    assert_eq!(spec().operations(), 5);
}

#[test]
fn server_base_paths() {
    let doc = json!({
        "openapi": "3.0.3",
        "servers": [
            { "url": "https://api.example.com/shop/" },
            { "url": "/{stage}/shop", "variables": { "stage": { "default": "test" } } },
            { "url": "https://api.example.com" },
            { "url": "https://{region}.example.com/{base}" }
        ],
        "paths": { "/orders": { "get": {} }, "/": { "get": {} } }
    });
    assert_eq!(server_paths(&doc), ["/test/shop", "/shop"]);
    let spec = Spec::compile(&doc).unwrap();
    let headers = HeaderMap::new();
    let check = |path| {
        spec.check(&Request {
            method: "GET",
            path,
            version: None,
            query: "",
            headers: &headers,
        })
        .violations
    };
    for path in ["/shop/orders", "/test/shop/orders", "/orders", "/shop", "/"] {
        assert!(check(path).is_empty(), "{path}");
    }
    for path in ["/shopping/orders", "/other/orders", "/shop/users"] {
        assert_eq!(check(path)[0].check, "path", "{path}");
    }

    // The gateway removed the version segment that starts the server URL.
    let doc = json!({ "openapi": "3.1.0", "servers": [{ "url": "https://api.example.com/v2/shop" }],
        "paths": { "/orders": { "get": {} } } });
    let spec = Spec::compile(&doc).unwrap();
    let check = |path, version| {
        spec.check(&Request {
            method: "GET",
            path,
            version,
            query: "",
            headers: &headers,
        })
        .violations
    };
    assert_eq!(check("/shop/orders", Some("2")), Vec::<Violation>::new());
    assert_eq!(check("/orders", Some("2")), Vec::<Violation>::new());
    assert_eq!(check("/shop/orders", None)[0].check, "path");
    assert_eq!(check("/shop/orders", Some("3"))[0].check, "path");
}
