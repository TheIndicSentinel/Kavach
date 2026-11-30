//! `docs/openapi.yaml` against the code (C6b): the same routes and methods
//! on each listener, the same problem codes, and every schema compiles.
//! What each response looks like is checked by `contract`, on every
//! response the integration tests see.

mod contract;
#[path = "support/routes.rs"]
mod routes;

use std::collections::BTreeSet;

use routes::{code_routes, spec_routes};
use serde_json::Value;

#[test]
fn the_spec_has_exactly_the_routes_and_methods_of_each_listener() {
    let code = code_routes();
    assert!(
        code["operator"].contains_key("/v1/evaluate"),
        "the route scan works"
    );
    assert!(code["agent"].contains_key("/v1/tools/{tool}"));
    assert_eq!(
        spec_routes(),
        code,
        "docs/openapi.yaml (left) and the routers (right) differ"
    );
}

#[test]
fn the_problem_codes_are_the_catalog() {
    let spec: BTreeSet<&str> = contract::spec()["components"]["schemas"]["ProblemCode"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let code: BTreeSet<&str> = kavach_api::problem::CODES
        .iter()
        .map(|(c, _, _)| *c)
        .collect();
    assert_eq!(
        spec, code,
        "ProblemCode in docs/openapi.yaml (left) and CODES (right)"
    );
}

#[test]
fn every_reference_resolves_and_every_schema_compiles() {
    fn walk(value: &Value, refs: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(Value::as_str) {
                    refs.push(r.to_string());
                }
                map.values().for_each(|v| walk(v, refs));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, refs)),
            _ => {}
        }
    }
    let spec = contract::spec();
    let mut refs = Vec::new();
    walk(spec, &mut refs);
    for r in &refs {
        assert!(
            r.starts_with("#/") && spec.pointer(&r[1..]).is_some(),
            "{r} does not resolve"
        );
    }
    let root = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "components": spec["components"],
        "anyOf": spec["components"]["schemas"]
            .as_object()
            .unwrap()
            .keys()
            .map(|k| serde_json::json!({ "$ref": format!("#/components/schemas/{k}") }))
            .collect::<Vec<_>>(),
    });
    jsonschema::validator_for(&root).expect("every schema in docs/openapi.yaml compiles");
}
