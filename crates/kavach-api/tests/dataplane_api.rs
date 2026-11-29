//! Agent surfaces over HTTP (H5a-5): `/v1/sor/events` issues mandates
//! idempotently and within limits; `/v1/authorize` is an agent-only
//! pre-check; startup refuses unsafe configurations.

mod agent_fixture;
mod contract;

use contract::{agent_router, router, sor_router};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;

use kavach_api::{ApiConfig, AppState, EvidenceStoreKind};
use kavach_credential::{open_credential, DecryptionKey};
use kavach_domain::authority::{AuthorityChange, AuthorityUpdateEvent};
use kavach_domain::mandate::{
    ConsentArtefactSubset, ConsentRecord, ConsentStatus, ContactPreferenceRecord,
    ContactPreferenceStatus,
};
use kavach_keys::InMemoryKeyProvider;
use kavach_ports::agent_evidence::AgentEvidenceStore;
use serde_json::{json, Value};
use tower::ServiceExt;

use agent_fixture::*;

#[tokio::test]
async fn sor_events_issue_once_and_retries_are_idempotent() {
    let s = state(50).await;
    let token = event("evt-1", "lms:loan/L-1").await;
    let post = |token: String| {
        send(
            sor_router(s.clone()),
            "/v1/sor/events",
            &[],
            json!({ "event": token }),
        )
    };
    let (status, first) = post(token.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["replayed"], false);

    // The LMS retries the same event: the existing mandate, not an error.
    let (status, again) = post(token).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(
        (again["mandate_id"].clone(), again["replayed"].clone()),
        (first["mandate_id"].clone(), json!(true))
    );

    // The same event id with other content is a conflict.
    let (status, body) = post(event("evt-1", "lms:loan/L-2").await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A tampered event (signature no longer matches) is refused.
    let tampered = event("evt-2", "lms:loan/L-3").await;
    let (head, sig) = tampered.rsplit_once('.').unwrap();
    let flipped = if sig.starts_with('A') { "B" } else { "A" };
    let (status, body) = post(format!("{head}.{flipped}{}", &sig[1..])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Oversized bodies are refused before parsing.
    let huge = json!({ "event": "x".repeat(kavach_api::dataplane::SOR_BODY_LIMIT + 1) });
    let (status, _) = send(sor_router(s.clone()), "/v1/sor/events", &[], huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn signed_destination_updates_require_an_enabled_postgres_vault() {
    let s = state(50).await;
    let (status, _) = send(
        sor_router(s.clone()),
        "/v1/sor/authority-updates",
        &[],
        json!({ "event": "unused" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = send(
        sor_router(s),
        "/v1/sor/reference-destinations",
        &[],
        json!({ "event": "unused" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let mut config = config(EvidenceStoreKind::Memory, true, 50);
    config.dataplane.as_mut().unwrap().reference_vault =
        Some(kavach_api::dataplane::ReferenceVaultConfig {
            key_file: std::env::temp_dir().join("unused-reference-vault.key"),
            key_id: "reference-v1".into(),
            previous_keys: Vec::new(),
        });
    let error = AppState::from_config(&config)
        .await
        .err()
        .expect("memory storage cannot enable the persistent vault");
    assert!(
        format!("{error:?}").contains("requires the Postgres evidence store"),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // One Postgres API flow covers grants, opt-outs, and withdrawals.
async fn signed_consent_and_preference_updates_use_the_postgres_writer() {
    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    let mut config = config(
        EvidenceStoreKind::Postgres {
            database_url: runtime,
        },
        true,
        50,
    );
    config.migration_database_url = Some(owner);
    let s = Arc::new(
        AppState::from_config(&config)
            .await
            .expect("Postgres state"),
    );
    let now = chrono::Utc::now();
    let expires_at = now + chrono::Duration::days(2);

    let grant = AuthorityUpdateEvent {
        update_id: "api-consent-grant-1".into(),
        tenant_id: "default".into(),
        system: "lms".into(),
        occurred_at: now,
        nonce: "nonce-api-grant-1".into(),
        change: AuthorityChange::Consent(ConsentRecord {
            consent_id: "C-7f3a".into(),
            tenant_id: "default".into(),
            subject_ref: SUBJECT.into(),
            purposes: set(&["loan_recovery"]),
            expires_at,
            active: true,
            artefact: Some(ConsentArtefactSubset {
                data_types: set(&["financial_information"]),
                valid_from: now,
                data_from: now,
                data_to: expires_at,
                status: ConsentStatus::Active,
            }),
        }),
    };
    let grant_jws = sign_authority_update(&grant).await;
    let post = |token: String| {
        send(
            sor_router(s.clone()),
            "/v1/sor/authority-updates",
            &[],
            json!({ "event": token }),
        )
    };
    let (status, first) = post(grant_jws.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["replayed"], false);
    let (status, replay) = post(grant_jws).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["replayed"], true);

    let preference = AuthorityUpdateEvent {
        update_id: "api-preference-opt-out-1".into(),
        tenant_id: "default".into(),
        system: "lms".into(),
        occurred_at: now,
        nonce: "nonce-api-pref-1".into(),
        change: AuthorityChange::ContactPreference(ContactPreferenceRecord {
            tenant_id: "default".into(),
            subject_ref: SUBJECT.into(),
            channel: "whatsapp".into(),
            status: ContactPreferenceStatus::OptedOut,
            valid_from: now,
            expires_at,
        }),
    };
    let preference_jws = sign_authority_update(&preference).await;
    let (status, first) = post(preference_jws.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, replay) = post(preference_jws).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["replayed"], true);

    let _mandate = issue(&s, "api-consent-withdrawal-mandate").await;
    let withdrawal = AuthorityUpdateEvent {
        update_id: "api-consent-withdrawal-1".into(),
        tenant_id: "default".into(),
        system: "lms".into(),
        occurred_at: now + chrono::Duration::seconds(1),
        nonce: "nonce-api-withdraw-1".into(),
        change: AuthorityChange::Consent(ConsentRecord {
            consent_id: "C-7f3a".into(),
            tenant_id: "default".into(),
            subject_ref: SUBJECT.into(),
            purposes: set(&["loan_recovery"]),
            expires_at,
            active: false,
            artefact: Some(ConsentArtefactSubset {
                data_types: set(&["financial_information"]),
                valid_from: now,
                data_from: now,
                data_to: expires_at,
                status: ConsentStatus::Revoked,
            }),
        }),
    };
    let withdrawal_jws = sign_authority_update(&withdrawal).await;
    let (status, first) = post(withdrawal_jws.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["revoked_count"], 1);
    let (status, replay) = post(withdrawal_jws).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["revoked_count"], 1);
}

async fn sign_authority_update(event: &AuthorityUpdateEvent) -> String {
    let mut issuer = InMemoryKeyProvider::new();
    issuer.insert_seed("lms-issuer-1", [2u8; 32]).unwrap();
    kavach_mandate::jws::sign(
        &issuer,
        "lms-issuer-1",
        kavach_mandate::jws::TYP_AUTHORITY_UPDATE,
        event,
    )
    .await
    .expect("signed authority update")
}

#[tokio::test]
async fn sor_events_are_rate_limited() {
    let s = state(2).await;
    let mut statuses = Vec::new();
    for i in 0..4 {
        let (status, _) = send(
            sor_router(s.clone()),
            "/v1/sor/events",
            &[],
            json!({ "event": event(&format!("rl-{i}"), "lms:loan/L-1").await }),
        )
        .await;
        statuses.push(status);
    }
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
}

#[tokio::test]
async fn authorize_is_an_agent_only_precheck() {
    let s = state(50).await;
    let mandate = issue(&s, "evt-a").await;
    let bearer = |t: String| ("authorization", format!("Bearer {t}"));

    let (status, body) = send(
        agent_router(s.clone()),
        "/v1/authorize",
        &[bearer(agent_token("collections-agent"))],
        read_fields(&mandate, "q-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decision"], "PASS", "{body}");
    assert_eq!(body["precheck"], true);
    let dp = s.dataplane().unwrap();
    assert!(
        dp.core()
            .store()
            .records("default", 0)
            .await
            .unwrap()
            .is_empty(),
        "nothing recorded"
    );
    assert_eq!(dp.core().prechecks(), 1);

    // Another agent's token on the holder's mandate: a decision, BLOCK.
    // (No passport at all: refused before deciding.)
    let (status, _) = send(
        agent_router(s.clone()),
        "/v1/authorize",
        &[bearer(agent_token("rogue-agent"))],
        read_fields(&mandate, "q-2"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unknown mandate: BLOCK-shaped, not an error.
    let (status, body) = send(
        agent_router(s.clone()),
        "/v1/authorize",
        &[bearer(agent_token("collections-agent"))],
        read_fields("no-such-mandate", "q-3"),
    )
    .await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("BLOCK"))
    );
    // A blocked agent gets the decision and reasons, nothing on how to
    // pass: counterfactuals are offline and CLI-only (no probing oracle).
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["decision", "precheck", "reasons"], "{body}");
}

#[tokio::test]
async fn operator_and_agent_credentials_do_not_cross() {
    let s = state(50).await;
    let mandate = issue(&s, "evt-x").await;
    let bearer = |t: String| ("authorization", format!("Bearer {t}"));
    let authorize = |headers: Vec<(&'static str, String)>| {
        let s = s.clone();
        let body = read_fields(&mandate, "x-1");
        async move {
            send(agent_router(s), "/v1/authorize", &headers, body)
                .await
                .0
        }
    };
    assert_eq!(authorize(vec![]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        authorize(vec![bearer(operator_token())]).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        authorize(vec![("x-kavach-principal", "collections-agent".into())]).await,
        StatusCode::UNAUTHORIZED,
        "the operator header is never accepted on agent surfaces, even in --insecure-dev"
    );

    // An agent token is not an operator credential.
    let runtime = |t: String| {
        let s = s.clone();
        async move {
            router(s)
                .oneshot(
                    Request::get("/v1/runtime")
                        .header("authorization", format!("Bearer {t}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(
        runtime(agent_token("collections-agent")).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(runtime(operator_token()).await, StatusCode::OK);
}

#[tokio::test]
async fn startup_refuses_unsafe_agent_configurations() {
    // Memory stores without --insecure-dev.
    let err = AppState::from_config(&config(EvidenceStoreKind::Memory, false, 50))
        .await
        .err()
        .expect("refused");
    let message = format!("{err:?}");
    assert!(
        message.contains("Postgres") || message.contains("clock"),
        "{message}"
    );
    // One audience for operators and agents.
    let mut same = config(EvidenceStoreKind::Memory, true, 50);
    same.dataplane.as_mut().unwrap().agent_oidc.audience = "kavach-api".into();
    let err = AppState::from_config(&same).await.err().expect("refused");
    assert!(format!("{err:?}").contains("audience"), "{err:?}");
}

/// The tool registry is security-critical configuration: refused when
/// unsigned (outside --insecure-dev), tampered after signing, or off-pin.
#[tokio::test]
async fn startup_refuses_unsigned_tampered_or_unpinned_tool_registries() {
    let refused = |config: ApiConfig| async move {
        format!(
            "{:?}",
            AppState::from_config(&config).await.err().expect("refused")
        )
    };
    // Without --insecure-dev the registry is checked before the clock and
    // stores, so memory stores do not mask the refusal.
    let mut unsigned = config(EvidenceStoreKind::Memory, true, 50);
    unsigned.insecure_dev = false;
    let dp = unsigned.dataplane.as_mut().unwrap();
    dp.tool_signers = None;
    let message = refused(unsigned).await;
    assert!(message.contains("must be signed"), "{message}");

    let tampered = config(EvidenceStoreKind::Memory, true, 50);
    let path = tampered.dataplane.as_ref().unwrap().tool_registry.clone();
    let widened = std::fs::read_to_string(&path)
        .unwrap()
        .replace("values: [whatsapp, sms]", "values: [whatsapp, sms, email]");
    std::fs::write(&path, widened).unwrap();
    let mut unpinned = tampered.clone();
    unpinned.dataplane.as_mut().unwrap().tool_registry_sha256 = None;
    let message = refused(tampered).await;
    assert!(message.contains("pinned"), "{message}");
    let message = refused(unpinned).await;
    assert!(message.contains("signature covers"), "{message}");

    // A signer trusted for packs only cannot vouch for tools.
    let pack_only = config(EvidenceStoreKind::Memory, true, 50);
    let signers = pack_only
        .dataplane
        .as_ref()
        .unwrap()
        .tool_signers
        .clone()
        .unwrap();
    let text = std::fs::read_to_string(&signers)
        .unwrap()
        .replace("[\"tool\"]", "[\"pack\"]");
    std::fs::write(&signers, text).unwrap();
    let message = refused(pack_only).await;
    assert!(
        message.contains("not trusted to sign tool registries"),
        "{message}"
    );
}

/// The pre-check runs the same registry extraction as the gateway: malformed
/// requests are 400 (nothing recorded), policy violations are a BLOCK.
#[tokio::test]
async fn precheck_uses_the_tool_registry() {
    let s = state(50).await;
    let mandate = issue(&s, "evt-reg").await;
    let auth = [(
        "authorization",
        format!("Bearer {}", agent_token("collections-agent")),
    )];
    let post = |body: Value| send(agent_router(s.clone()), "/v1/authorize", &auth, body);
    let reminder = |channel: &str| {
        json!({
            "tool": "send_reminder",
            "mandate_id": mandate,
            "request_id": "reg-1",
            "params": {
                "subject_ref": SUBJECT,
                "channel": channel,
                "template_id": "emi_reminder_v1"
            }
        })
    };
    let (status, body) = post(reminder("whatsapp")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Off-allowlist channel: a decision (BLOCK), not an error.
    let (status, body) = post(reminder("+919876543210")).await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("BLOCK")),
        "{body}"
    );
    assert!(!body.to_string().contains("9876543210"), "{body}");

    // Malformed: 400, and the error never quotes the offending value.
    let mut timestamp = reminder("whatsapp");
    timestamp["params"]["timestamp"] = json!("2026-10-01T05:00:00Z");
    let mut free_text = reminder("whatsapp");
    free_text["params"]["message"] = json!("call +91 98765 43210 now");
    let mut wrong_type = reminder("whatsapp");
    wrong_type["params"]["channel"] = json!(9_876_543_210_u64);
    let mut old_shape = reminder("whatsapp");
    old_shape["action"] = json!("send_reminder");
    // serde_json would read this key's value as a string of JSON: the
    // subject below would become the string inside it.
    let mut raw_value_key = reminder("whatsapp");
    raw_value_key["params"]["subject_ref"] =
        json!({ "$serde_json::private::RawValue": format!("{:?}", SUBJECT) });
    for bad in [
        timestamp,
        free_text,
        wrong_type,
        old_shape,
        raw_value_key,
        json!({ "tool": "update_status", "mandate_id": mandate, "request_id": "r", "params": {} }),
    ] {
        let (status, body) = post(bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad} -> {body}");
        // Without the server's random request id, which can hold "98765"
        // by chance and never holds caller input.
        let mut shown = body.clone();
        if let Some(fields) = shown.as_object_mut() {
            fields.remove("request_id");
        }
        assert!(!shown.to_string().contains("98765"), "{body}");
    }
    assert!(
        s.dataplane()
            .unwrap()
            .core()
            .store()
            .records("default", 0)
            .await
            .unwrap()
            .is_empty(),
        "pre-checks record nothing"
    );
}

/// Postgres, no development stand-ins (kernel clock), as in production.
#[tokio::test(flavor = "multi_thread")]
async fn agent_surfaces_on_postgres() {
    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    let mut config = config(
        EvidenceStoreKind::Postgres {
            database_url: runtime,
        },
        false,
        50,
    );
    config.migration_database_url = Some(owner);
    let s = Arc::new(
        AppState::from_config(&config)
            .await
            .expect("production-shaped start"),
    );
    seed_fixture_authority(&s, "pg", chrono::Utc::now()).await;
    let mandate = issue(&s, "evt-pg").await;
    let (status, body) = send(
        agent_router(s.clone()),
        "/v1/authorize",
        &[(
            "authorization",
            format!("Bearer {}", agent_token("collections-agent")),
        )],
        read_fields(&mandate, "pg-1"),
    )
    .await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("PASS")),
        "{body}"
    );
}

/// Key rotation with an overlap period (K3): after the mandate signing key
/// changes, mandates signed by the earlier key still verify while that key
/// is listed in `previous_mandate_keys` (verify-only), and stop verifying
/// once it is removed. Two API instances over one database, as across a
/// restart.
#[tokio::test(flavor = "multi_thread")]
async fn mandates_signed_before_a_rotation_verify_only_while_the_old_key_is_listed() {
    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    let mut config = config(
        EvidenceStoreKind::Postgres {
            database_url: runtime,
        },
        false,
        50,
    );
    config.migration_database_url = Some(owner);
    let dp = config.dataplane.clone().unwrap();
    let auth = [(
        "authorization",
        format!("Bearer {}", agent_token("collections-agent")),
    )];
    let precheck = |s: Arc<AppState>, mandate: String, request: &'static str| {
        let auth = auth.clone();
        async move {
            let (status, body) = send(
                agent_router(s),
                "/v1/authorize",
                &auth,
                read_fields(&mandate, request),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["decision"].as_str().unwrap().to_string()
        }
    };

    let before = Arc::new(AppState::from_config(&config).await.expect("start"));
    seed_fixture_authority(&before, "rot", chrono::Utc::now()).await;
    let old = issue(&before, "evt-rot-1").await;
    drop(before);

    // Rotate: kavach-mandate-2 signs; kavach-mandate-1 verifies only.
    agent_fixture::owner_only(
        &dp.mandate_keys_dir.join("kavach-mandate-2.ed25519"),
        &hex::encode([9u8; 32]),
    );
    let old_public = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let mut mandates: Value =
        serde_json::from_str(&std::fs::read_to_string(&dp.mandate_config).unwrap()).unwrap();
    mandates["signing_kid"] = json!("kavach-mandate-2");
    mandates["previous_mandate_keys"] =
        json!([{ "kid": "kavach-mandate-1", "public_key": old_public }]);
    std::fs::write(&dp.mandate_config, mandates.to_string()).unwrap();
    let during = Arc::new(AppState::from_config(&config).await.expect("rotated start"));
    assert_eq!(precheck(during.clone(), old.clone(), "rot-1").await, "PASS");
    let new = issue(&during, "evt-rot-2").await;
    assert_eq!(precheck(during.clone(), new.clone(), "rot-2").await, "PASS");
    drop(during);

    // The current key cannot be listed as a previous one.
    mandates["previous_mandate_keys"] = json!([{ "kid": "kavach-mandate-2",
        "public_key": hex::encode(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes()) }]);
    std::fs::write(&dp.mandate_config, mandates.to_string()).unwrap();
    let err = AppState::from_config(&config).await.err().expect("refused");
    assert!(err.to_string().contains("current signing key"), "{err}");

    // The overlap ends: the old key is gone, and so is its mandates' authority.
    mandates["previous_mandate_keys"] = json!([]);
    std::fs::write(&dp.mandate_config, mandates.to_string()).unwrap();
    let after = Arc::new(AppState::from_config(&config).await.expect("start after"));
    assert_eq!(precheck(after.clone(), old, "rot-3").await, "BLOCK");
    assert_eq!(precheck(after, new, "rot-4").await, "PASS");
}

/// The agent listener serves agent routes only; the operator listener does
/// not serve agent routes (ADR-007).
#[tokio::test]
async fn agent_and_operator_listeners_are_separate() {
    let s = state(50).await;
    let status = |app: axum::Router, method: &'static str, uri: &'static str| async move {
        app.oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    };
    for (method, uri) in [
        ("GET", "/v1/runtime"),
        ("GET", "/metrics"),
        ("GET", "/v1/admin/audit"),
        ("GET", "/v1/change-requests"),
        ("POST", "/v1/change-requests"),
        ("POST", "/v1/sor/events"),
        ("POST", "/v1/evaluate"),
    ] {
        assert_eq!(
            status(agent_router(s.clone()), method, uri).await,
            StatusCode::NOT_FOUND,
            "{method} {uri} must not be served to agents"
        );
    }
    assert_eq!(
        status(agent_router(s.clone()), "GET", "/health").await,
        StatusCode::OK
    );
    assert_eq!(
        status(router(s.clone()), "POST", "/v1/authorize").await,
        StatusCode::NOT_FOUND,
        "the operator listener does not serve agent routes"
    );
}

/// The broker is wired at startup: credentials are signed by the credential
/// key and readable only by the provider they are addressed to.
#[tokio::test]
async fn the_broker_issues_credentials_only_the_provider_can_open() {
    use kavach_ports::{CredentialBroker, CredentialRequest, Destination};
    let s = state(50).await;
    let dp = s.dataplane().unwrap();
    let destination = Destination::new("+910000000001");
    let now = chrono::Utc::now();
    let request = CredentialRequest {
        tenant_id: "default",
        agent_id: "collections-agent",
        mandate_id: "m-1",
        record_id: "rec-1",
        credential_id: "cred-api-1",
        audience: "mock-messaging",
        action: "send_reminder",
        destination: &destination,
        channel: "whatsapp",
        template_id: "emi_reminder_v1",
        expires_at: now + chrono::Duration::seconds(15),
        send_by: None,
        now,
    };
    let issued = dp.broker().issue(&request).await.unwrap();
    let credential_public = SigningKey::from_bytes(&[5u8; 32])
        .verifying_key()
        .to_bytes();
    let keys = kavach_jws::KeySet::new([kavach_ports::PublicKey {
        kid: "kavach-credential-1".into(),
        algorithm: kavach_ports::KeyAlgorithm::Ed25519,
        bytes: credential_public,
    }]);
    let claims = open_credential(
        issued.token.expose(),
        &keys,
        &messaging_key(),
        "mock-messaging",
        now,
    )
    .unwrap();
    assert_eq!(claims.req.destination.expose(), "+910000000001");
    assert_eq!(claims.jti, "cred-api-1");
    // The voice provider cannot read a messaging credential.
    let voice = DecryptionKey::from_bytes("mock-voice-enc-1", [13u8; 32]);
    assert!(open_credential(issued.token.expose(), &keys, &voice, "mock-messaging", now).is_err());
}

/// Key separation and provider keys are checked before anything is served.
#[tokio::test]
async fn startup_refuses_shared_credential_keys_and_missing_provider_keys() {
    let refused = |config: ApiConfig| async move {
        format!(
            "{:?}",
            AppState::from_config(&config).await.err().expect("refused")
        )
    };
    // The credential key id is the evidence key id.
    let mut shared_id = config(EvidenceStoreKind::Memory, true, 50);
    shared_id.dataplane.as_mut().unwrap().credential_key_id = "kavach-evidence-1".into();
    let message = refused(shared_id).await;
    assert!(message.contains("separate key"), "{message}");

    // A different id holding the mandate key's material.
    let copied = config(EvidenceStoreKind::Memory, true, 50);
    let dp = copied.dataplane.as_ref().unwrap();
    owner_only(
        &dp.credential_keys_dir.join("copied-1.ed25519"),
        &hex::encode([1u8; 32]),
    );
    let mut copied = copied.clone();
    copied.dataplane.as_mut().unwrap().credential_key_id = "copied-1".into();
    let message = refused(copied).await;
    assert!(
        message.contains("reuses the mandate or evidence key"),
        "{message}"
    );

    // The registry forwards to mock-voice, which has no encryption key.
    let missing = config(EvidenceStoreKind::Memory, true, 50);
    let path = missing.dataplane.as_ref().unwrap().providers.clone();
    std::fs::write(
        &path,
        json!({ "providers": [{ "audience": "mock-messaging", "kid": "mock-messaging-enc-1",
            "x25519_public_key": hex::encode(messaging_key().recipient().public),
            "endpoint": CLOSED_PORT }] })
        .to_string(),
    )
    .unwrap();
    let message = refused(missing).await;
    assert!(message.contains("mock-voice"), "{message}");

    // A low-order (all-zero) encryption key.
    let weak = config(EvidenceStoreKind::Memory, true, 50);
    let path = weak.dataplane.as_ref().unwrap().providers.clone();
    std::fs::write(
        &path,
        json!({ "providers": [
            { "audience": "mock-messaging", "kid": "k1", "x25519_public_key": hex::encode([0u8; 32]),
              "endpoint": CLOSED_PORT },
            { "audience": "mock-voice", "kid": "k2", "x25519_public_key": hex::encode([0u8; 32]),
              "endpoint": CLOSED_PORT },
        ]})
        .to_string(),
    )
    .unwrap();
    let message = refused(weak).await;
    assert!(message.contains("low-order"), "{message}");
}

/// The resolver is wired at startup, resolves only within the tenant, and
/// refuses a fixture holding a real-shaped number.
#[tokio::test]
async fn references_resolve_in_the_gateway_and_fixtures_hold_only_synthetic_numbers() {
    use kavach_ports::ReferenceResolver;
    let s = state(50).await;
    let resolver = s.dataplane().unwrap().resolver();
    let d = resolver
        .resolve("default", SUBJECT, "whatsapp")
        .await
        .unwrap();
    assert_eq!(d.expose(), "+910000000001");
    assert!(resolver.describe().starts_with("synthetic fixture"));
    assert!(resolver
        .resolve("other", SUBJECT, "whatsapp")
        .await
        .is_err());
    assert!(!resolver.describe().contains("+910"));

    let real = config(EvidenceStoreKind::Memory, true, 50);
    let path = real.dataplane.as_ref().unwrap().references.clone();
    std::fs::write(
        &path,
        json!({ "references": [{ "tenant_id": "default", "subject_ref": SUBJECT,
            "destinations": { "whatsapp": "+919876543210" } }] })
        .to_string(),
    )
    .unwrap();
    let message = format!(
        "{:?}",
        AppState::from_config(&real).await.err().expect("refused")
    );
    assert!(message.contains("synthetic"), "{message}");
    assert!(!message.contains("9876543210"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_postgres_reference_vault_selects_the_encrypted_resolver() {
    use kavach_ports::ReferenceResolver;

    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    let key_dir =
        std::env::temp_dir().join(format!("kavach-reference-api-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&key_dir).unwrap();
    let key_file = key_dir.join("vault.key");
    owner_only(&key_file, &hex::encode([37u8; 32]));

    let mut config = config(
        EvidenceStoreKind::Postgres {
            database_url: runtime,
        },
        true,
        50,
    );
    config.migration_database_url = Some(owner);
    config.dataplane.as_mut().unwrap().reference_vault =
        Some(kavach_api::dataplane::ReferenceVaultConfig {
            key_file,
            key_id: "reference-api-test".into(),
            previous_keys: Vec::new(),
        });

    let state = AppState::from_config(&config)
        .await
        .expect("Postgres vault starts");
    assert_eq!(
        state.dataplane().unwrap().resolver().describe(),
        "Postgres encrypted reference vault"
    );
    drop(state);
    std::fs::remove_dir_all(key_dir).unwrap();
}

/// Development keys (`dev-…`) never sign production evidence or credentials.
#[tokio::test]
async fn startup_refuses_development_keys_outside_insecure_dev() {
    let mut cfg = config(EvidenceStoreKind::Memory, false, 50);
    let dp = cfg.dataplane.as_mut().unwrap();
    owner_only(
        &dp.credential_keys_dir.join("dev-credential-1.ed25519"),
        &hex::encode([8u8; 32]),
    );
    dp.credential_key_id = "dev-credential-1".into();
    let message = format!(
        "{:?}",
        AppState::from_config(&cfg).await.err().expect("refused")
    );
    assert!(message.contains("development key"), "{message}");
    // The same key is accepted by a development stack.
    cfg.insecure_dev = true;
    AppState::from_config(&cfg).await.expect("dev stack starts");
}

/// A decision event holds the input's digest, never the input. Field names
/// are words, which random hex and timestamps cannot contain, so they are
/// substring checks; values are numbers, which hex and timestamps can ("740"
/// sits in a microsecond timestamp now and then), so they are looked for as
/// JSON values, not as substrings of the body.
fn assert_holds_no_input(body: &str, doc: &Value) {
    fn holds_number(value: &Value, wanted: i64) -> bool {
        match value {
            Value::Number(n) => n.as_i64() == Some(wanted),
            Value::String(text) => text == &wanted.to_string(),
            Value::Array(items) => items.iter().any(|v| holds_number(v, wanted)),
            Value::Object(map) => map.values().any(|v| holds_number(v, wanted)),
            _ => false,
        }
    }
    for raw in ["credit_score", "income", "debt_ratio", "loan_amount"] {
        assert!(!body.contains(raw), "raw input {raw} in {body}");
    }
    for raw in [85_000, 740] {
        assert!(!holds_number(doc, raw), "raw input {raw} in {body}");
    }
    let mut fields: Vec<&str> = doc["event"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert!(
        fields.contains(&"input_digest") && !fields.contains(&"input"),
        "the event holds the input's digest, never the input: {fields:?}"
    );
}

/// `GET /v1/decision-events/{evidence_id}` (`kavach why` for evaluate
/// decisions): admins only, every read audited, the input only as its
/// digest, and a tombstoned event redacted as export views show it.
#[tokio::test]
async fn decision_event_reads_are_admin_only_audited_and_hold_no_input() {
    use http_body_util::BodyExt;

    let s = state(50).await;
    let request = fresh_credit_request();
    let call = |method: &str, uri: String, token: Option<String>, body: Option<Value>| {
        let app = router(s.clone());
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        async move {
            let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let (status, body) = call(
        "POST",
        "/v1/evaluate".into(),
        Some(operator_token()),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = serde_json::from_str::<Value>(&body).unwrap()["evidence_id"]
        .as_str()
        .unwrap()
        .to_string();
    let uri = |id: &str| format!("/v1/decision-events/{id}");

    let (status, body) = call("GET", uri(&id), Some(operator_token()), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["tombstoned"], false);
    assert_eq!(doc["event"]["evidence_id"], id.as_str());
    assert!(doc["event"]["input_digest"].is_string());
    assert_holds_no_input(&body, &doc);

    let viewer = token(
        "kavach-api",
        json!({ "sub": "viewer-1", "groups": ["viewers"] }),
    );
    assert_eq!(
        call("GET", uri(&id), Some(viewer), None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call("GET", uri(&id), None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call("GET", uri("NOT-A-UUID"), Some(operator_token()), None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let unknown = "00000000-0000-4000-8000-000000000000";
    assert_eq!(
        call("GET", uri(unknown), Some(operator_token()), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Tombstoned: redacted as export views show it, and marked.
    s.retention()
        .tombstone(
            &id,
            kavach_storage::TombstoneReason::DpdpErasure,
            "ops-1",
            "ops-2",
        )
        .await
        .unwrap();
    let (status, body) = call("GET", uri(&id), Some(operator_token()), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["tombstoned"], true);
    assert_eq!(doc["event"]["reason_codes"], json!([]));

    let audit = s.admin().list_audit("default", 50).await.unwrap();
    let reads: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "read_evidence" && e.resource_type == "decision_event")
        .map(|e| (e.resource_id.clone(), e.payload["found"].clone()))
        .collect();
    assert_eq!(
        reads.len(),
        3,
        "two reads of the event and one unknown: {reads:?}"
    );
    assert!(reads.contains(&(unknown.to_string(), json!(false))));
}

/// The golden clean credit request, timed now.
fn fresh_credit_request() -> Value {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../golden/finance/v0/credit_clean.json")).unwrap();
    let mut request = fixture["request"].clone();
    let now = chrono::Utc::now().to_rfc3339();
    request["decision_time"] = now.clone().into();
    request["consent"]["timestamp"] = now.into();
    request
}

/// A development clock is refused by the API itself: outside
/// `--insecure-dev`, and with any signing key that is not a `dev-` key. Its
/// endpoint does not exist on a stack without a fixed development clock.
#[tokio::test]
async fn the_api_refuses_a_development_clock_outside_a_dev_stack() {
    let clock = kavach_api::dev_clock::DevClock::fixed(chrono::Utc::now());
    let refused = |insecure_dev: bool| {
        let mut api = config(EvidenceStoreKind::Memory, insecure_dev, 50);
        api.dataplane.as_mut().unwrap().dev_clock = Some(clock.clone());
        async move {
            match AppState::from_config(&api).await {
                Ok(_) => String::new(),
                Err(e) => e.to_string(),
            }
        }
    };
    assert!(
        refused(false).await.contains("outside --insecure-dev"),
        "{}",
        refused(false).await
    );
    // The fixture's keys are production-named (not dev-).
    let why = refused(true).await;
    assert!(why.contains("development keys only"), "{why}");

    let s = state(50).await;
    let (status, _) = send(
        router(s),
        "/v1/dev/clock",
        &[("authorization", format!("Bearer {}", operator_token()))],
        json!({ "at": "2030-01-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
