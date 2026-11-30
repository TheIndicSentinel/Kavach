//! Audience cases for the checked-in credential (REMEDIATION_PLAN P1.12):
//! `tests/vectors/audience-v1.json`. The token of `credential-v1.json`,
//! opened by a provider that names each audience in turn, at that file's
//! `verify_at` and with its keys. Each case states its expected result,
//! accept or reject with the reason `audience`. The same file is checked by
//! the Python verifier (`conformance/test_kavach_verify.py`) and in Node
//! with `jose` (`scripts/jose-crosscheck/edge.mjs`). See docs/CONFORMANCE.md.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::DateTime;
use kavach_credential::{check_time, decrypt_and_verify, DecryptionKey};
use kavach_jws::KeySet;
use kavach_ports::{KeyAlgorithm, PublicKey};
use serde_json::Value;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/");

fn read(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("{DIR}{name}")).expect("vector file")).unwrap()
}

fn bytes32(jwk: &Value, member: &str) -> [u8; 32] {
    URL_SAFE_NO_PAD
        .decode(jwk[member].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn every_audience_case_has_its_expected_result() {
    let doc = read("audience-v1.json");
    let credential = read(doc["credential_vector"].as_str().unwrap());
    let signing = &credential["credential_signing_jwk"];
    let keys = KeySet::new([PublicKey {
        kid: signing["kid"].as_str().unwrap().into(),
        algorithm: KeyAlgorithm::Ed25519,
        bytes: bytes32(signing, "x"),
    }]);
    let provider = &credential["provider_jwk"];
    let key = DecryptionKey::from_bytes(provider["kid"].as_str().unwrap(), bytes32(provider, "d"));
    let token = credential["token"].as_str().unwrap();
    let at = DateTime::from_timestamp(credential["verify_at"].as_i64().unwrap(), 0).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = decrypt_and_verify(token, &keys, &key, case["audience"].as_str().unwrap())
            .and_then(|claims| check_time(&claims, at, 0));
        match case["expect"].as_str().unwrap() {
            "accept" => assert!(got.is_ok(), "{name}: {got:?}"),
            "reject" => {
                let err = got.expect_err(name).to_string();
                assert_eq!(case["reason"], "audience", "{name}");
                assert!(err.contains("another audience"), "{name}: {err}");
            }
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
