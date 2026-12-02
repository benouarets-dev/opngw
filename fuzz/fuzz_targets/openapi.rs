//! Request validation runs on untrusted paths, query strings and bodies: it must never panic and
//! stays bounded, whatever arrives (recursive schema, arrays, patterns).
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use opngw_waf::openapi::{Request, Spec};

static SPEC: LazyLock<Spec> = LazyLock::new(|| {
    Spec::compile(&serde_json::json!({
        "openapi": "3.1.0",
        "paths": {
            "/items/{id}": { "get": { "parameters": [
                { "name": "id", "in": "path", "schema": { "type": "integer" } },
                { "name": "tags", "in": "query", "schema": { "type": "array", "items": { "type": "string", "pattern": "^[a-z]{1,8}$" } } }
            ] } },
            "/nodes": { "post": { "requestBody": { "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/Node" } } } } } }
        },
        "components": { "schemas": { "Node": {
            "type": "object",
            "properties": {
                "name": { "type": "string", "maxLength": 16 },
                "children": { "type": "array", "items": { "$ref": "#/components/schemas/Node" } }
            },
            "anyOf": [{ "required": ["name"] }, { "required": ["children"] }]
        } } }
    }))
    .expect("valid document")
});

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (path, query) = text.split_once('?').unwrap_or((&text, ""));
    let headers = http::HeaderMap::new();
    for (method, path) in [("GET", path), ("POST", "/nodes")] {
        let matched = SPEC.check(&Request {
            method,
            path,
            version: Some("1"),
            query,
            headers: &headers,
        });
        let _ = SPEC.check_body(&matched, Some("application/json"), data);
    }
});
