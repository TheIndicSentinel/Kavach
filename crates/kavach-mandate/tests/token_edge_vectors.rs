//! Edge-case mandate tokens (REMEDIATION_PLAN P1.12):
//! `tests/vectors/token-edge-v1.json`. Each token is genuinely signed by the
//! mandate key of `mandate-v1.json`, so only the named rule can refuse it,
//! and each states its expected result: accept, or reject with a reason
//! (`version`, `duplicate` or `number`). The same file is checked by the
//! Python verifier (`conformance/test_kavach_verify.py`) and in Node with
//! `jose` (`scripts/jose-crosscheck/edge.mjs`). See docs/CONFORMANCE.md.
//!
//! The tokens are built from the `root` mandate of `mandate-v1.json`, which
//! is not changed. Regenerate only on a deliberate format change:
//! `cargo test -p kavach-mandate --test token_edge_vectors -- --ignored generate`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kavach_domain::mandate::Mandate;
use kavach_keys::InMemoryKeyProvider;
use kavach_mandate::jws::{self, KeySet, TYP_MANDATE};
use kavach_ports::{KeyProvider, PublicKey};
use serde_json::{json, Value};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/token-edge-v1.json"
);
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/mandate-v1.json");
const MANDATE_KID: &str = "kavach-mandate-kat";
const MANDATE_SEED: [u8; 32] = [31u8; 32];

fn read(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("vector file")).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Signs `payload` exactly as given, so a malformed payload stays malformed.
fn sign(payload: &str) -> String {
    let mut provider = InMemoryKeyProvider::new();
    provider.insert_seed(MANDATE_KID, MANDATE_SEED).unwrap();
    let header = format!(r#"{{"alg":"EdDSA","kid":"{MANDATE_KID}","typ":"{TYP_MANDATE}"}}"#);
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(provider.sign(MANDATE_KID, input.as_bytes()))
        .unwrap();
    format!("{input}.{}", b64(&sig))
}

/// `text` with `from` (which must occur exactly once) replaced by `to`.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replacen(from, to, 1)
}

fn build() -> Value {
    let source = read(SOURCE);
    let root = source["mandates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "root")
        .unwrap();
    let payload = &root["payload"];
    let canonical = String::from_utf8(kavach_ports::jcs::to_vec(payload).unwrap()).unwrap();
    let mut v2 = payload.clone();
    v2["mv"] = 2.into();
    let v2 = String::from_utf8(kavach_ports::jcs::to_vec(&v2).unwrap()).unwrap();
    let case = |name: &str, expect: &str, reason: Option<&str>, note: &str, text: &str| {
        let mut c = json!({"name": name, "expect": expect, "note": note, "token": sign(text)});
        if let Some(reason) = reason {
            c["reason"] = reason.into();
        }
        c
    };
    json!({
        "description": "Edge-case mandate tokens, each genuinely signed by mandate_key so only the named rule can refuse it, with its expected result: accept, or reject with a reason (version, duplicate, number). Built from the root mandate of mandate-v1.json (unchanged) by crates/kavach-mandate/tests/token_edge_vectors.rs; checked by that test, conformance/test_kavach_verify.py and scripts/jose-crosscheck/edge.mjs. REMEDIATION_PLAN P1.12.",
        "mandate_key": source["mandate_key"],
        "cases": [
            case("root-mandate", "accept", None,
                 "the root mandate of mandate-v1.json, canonical", &canonical),
            case("unsupported-version", "reject", Some("version"),
                 "mv is 2; only version 1 exists", &v2),
            case("duplicate-member", "reject", Some("duplicate"),
                 "mv appears twice with the same value",
                 &edit(&canonical, r#""mv":1,"#, r#""mv":1,"mv":1,"#)),
            case("duplicate-member-escaped-name", "reject", Some("duplicate"),
                 "the second name is m\\u0076, which reads as mv",
                 &edit(&canonical, r#""mv":1,"#, r#""mv":1,"mv":1,"#)),
            case("duplicate-member-other-value", "reject", Some("duplicate"),
                 "purpose appears twice; a reader that keeps the last value would see marketing",
                 &edit(&canonical, r#""purpose":"loan_recovery","#,
                       r#""purpose":"loan_recovery","purpose":"marketing","#)),
            case("number-one-past-max-safe", "reject", Some("number"),
                 "a ceiling of 2^53",
                 &edit(&canonical, r#""waiver_bps":1000"#, r#""waiver_bps":9007199254740992"#)),
            case("number-one-past-min-safe", "reject", Some("number"),
                 "a ceiling of -2^53",
                 &edit(&canonical, r#""waiver_bps":1000"#, r#""waiver_bps":-9007199254740992"#)),
        ],
    })
}

#[test]
#[ignore = "regenerates the checked-in vector; run only on a deliberate format change"]
fn generate() {
    std::fs::write(PATH, serde_json::to_string_pretty(&build()).unwrap() + "\n").unwrap();
}

#[test]
fn the_generator_is_deterministic_and_matches_the_file() {
    assert_eq!(build(), read(PATH));
}

#[test]
fn the_accepted_case_is_the_root_token_of_mandate_v1() {
    let source = read(SOURCE);
    let root = source["mandates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "root")
        .unwrap();
    assert_eq!(read(PATH)["cases"][0]["token"], root["token"]);
}

/// The reason a token was refused, from Kavach's error text.
fn reason(message: &str) -> &'static str {
    [
        ("unknown mandate version", "version"),
        ("duplicate field", "duplicate"),
        ("not a safe integer", "number"),
    ]
    .iter()
    .find(|(text, _)| message.contains(text))
    .map_or("other", |(_, r)| r)
}

/// Verified as a stored mandate is (`MandateService::check_record`): the
/// signature and canonical form, then the form rules.
fn verify(token: &str, keys: &KeySet) -> Result<Mandate, String> {
    let (_, mandate): (String, Mandate) =
        jws::verify(token, TYP_MANDATE, keys).map_err(|e| e.to_string())?;
    mandate.check_form()?;
    Ok(mandate)
}

#[test]
fn every_case_has_its_expected_result() {
    let doc = read(PATH);
    let jwk = &doc["mandate_key"];
    let keys = KeySet::new([PublicKey {
        kid: jwk["kid"].as_str().unwrap().into(),
        algorithm: kavach_ports::KeyAlgorithm::Ed25519,
        bytes: URL_SAFE_NO_PAD
            .decode(jwk["x"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    }]);
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = verify(case["token"].as_str().unwrap(), &keys);
        match case["expect"].as_str().unwrap() {
            "accept" => assert!(got.is_ok(), "{name}: {got:?}"),
            "reject" => {
                let err = got.err().unwrap_or_else(|| panic!("{name} was accepted"));
                assert_eq!(reason(&err), case["reason"], "{name}: {err}");
            }
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
