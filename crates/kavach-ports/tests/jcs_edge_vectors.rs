//! Edge cases for `kavach_ports::jcs` (REMEDIATION_PLAN P1.12):
//! `tests/vectors/jcs-edge-v1.json`. Each case states its expected result,
//! accept (with the canonical form) or reject (with the reason), and the
//! same file is checked by the Python verifier
//! (`conformance/test_kavach_verify.py`) and in Node
//! (`scripts/jose-crosscheck/edge.mjs`). See docs/CONFORMANCE.md.
//!
//! Kavach reads JSON text with serde_json and canonicalises the value; a
//! number is refused either when serde_json cannot hold it or when
//! `jcs::to_vec` finds it is not a safe integer. Both count as a refusal
//! for the reason `number`. A string holding a lone UTF-16 surrogate is
//! refused by serde_json, for the reason `string`.

use serde_json::Value;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/jcs-edge-v1.json"
);

/// Canonical text, or the reason it was refused.
fn canonicalise(input: &str) -> Result<String, &'static str> {
    let value: Value = serde_json::from_str(input).map_err(|e| reason(&e.to_string()))?;
    let bytes = kavach_ports::jcs::to_vec(&value).map_err(|e| reason(&e.to_string()))?;
    Ok(String::from_utf8(bytes).unwrap())
}

fn reason(message: &str) -> &'static str {
    if message.contains("not a safe integer") || message.contains("number out of range") {
        "number"
    } else if message.contains("surrogate") || message.contains("hex escape") {
        // serde_json: "lone leading surrogate in hex escape", or, for a high
        // surrogate with no low one after it, "unexpected end of hex escape".
        "string"
    } else {
        "other"
    }
}

#[test]
fn every_edge_case_has_its_expected_result() {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = canonicalise(case["input"].as_str().unwrap());
        match case["expect"].as_str().unwrap() {
            "accept" => assert_eq!(
                got.as_deref(),
                Ok(case["canonical"].as_str().unwrap()),
                "{name}"
            ),
            "reject" => assert_eq!(got.err(), Some(case["reason"].as_str().unwrap()), "{name}"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
