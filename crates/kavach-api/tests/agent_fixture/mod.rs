//! Production-shaped agent-surface fixtures shared by the API tests:
//! keys, a signed tool registry, providers, references, mandates, tokens.
#![allow(dead_code)]

use crate::contract::{agent_router, sor_router};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use kavach_api::dataplane::{DataplaneConfig, TestClock};
use kavach_api::{
    AccessControlKind, ApiConfig, AppState, EvidenceStoreKind, JwksSource, OidcConfig,
};
use kavach_credential::DecryptionKey;
use kavach_domain::authority::{AuthorityChange, AuthorityUpdateEvent};
use kavach_domain::mandate::{
    AgentPassport, ConsentArtefactSubset, ConsentRecord, ConsentStatus, ContactPreferenceRecord,
    ContactPreferenceStatus, ContactWindow, DelegationRules, MandateTemplate, SorEvent, TimeZoneId,
};
use kavach_jws::KeySet;
use kavach_keys::InMemoryKeyProvider;
use kavach_mock_provider::{MockProvider, ProviderConfig};
use kavach_ports::agent_evidence::{AgentEvidenceStore, Outcome};
use kavach_ports::{KeyAlgorithm, PublicKey, TimeSource};
use kavach_ports_testkit::FakeClock;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

pub const ISSUER: &str = "https://idp.test/realms/kavach";
pub const KID: &str = "test-key-1";
pub const IDP_SEED: [u8; 32] = [42u8; 32];
pub const TOOL_SEED: [u8; 32] = [7u8; 32];
pub const SUBJECT: &str = "ref:borrower:B-9382";
/// The borrower the revocation attacks use (catalog v4); never contacted.
pub const ATTACK_SUBJECT: &str = "ref:borrower:B-ATTACK";

pub fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

pub fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(ToString::to_string).collect()
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn token(audience: &str, claims: Value) -> String {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&IDP_SEED);
    let mut claims = claims;
    claims["iss"] = ISSUER.into();
    claims["aud"] = audience.into();
    claims["iat"] = now().into();
    claims["exp"] = (now() + 300).into();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KID.into());
    encode(&header, &claims, &EncodingKey::from_ed_der(&der)).unwrap()
}

pub fn agent_token(agent: &str) -> String {
    token(
        "kavach-agents",
        json!({ "sub": format!("svc-{agent}"), "azp": agent }),
    )
}

pub fn operator_token() -> String {
    token(
        "kavach-api",
        json!({ "sub": "ops-1", "groups": ["admins"] }),
    )
}

#[cfg(unix)]
pub fn owner_only(path: &Path, contents: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(contents.as_bytes()).unwrap();
}

#[cfg(not(unix))]
pub fn owner_only(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
}

pub fn template() -> MandateTemplate {
    MandateTemplate {
        tenant_id: "default".into(),
        event_type: "loan.dpd30".into(),
        purpose: "loan_recovery".into(),
        actions: set(&["read_fields", "send_reminder", "place_call", "propose_plan"]),
        data_fields: set(&["name", "overdue_amount", "loan_ref"]),
        channels: set(&["whatsapp", "voice"]),
        window: Some(ContactWindow {
            tz: TimeZoneId::AsiaKolkata,
            from_min: 8 * 60,
            to_min: 19 * 60,
            max_per_day: 3,
        }),
        // Waivers above 10% need a human (acceptance scenario 6).
        ceilings: BTreeMap::from([("waiver_bps".to_string(), 1000)]),
        ttl_seconds: 7 * 24 * 3600,
        // A translation sub-agent may receive a narrower child (scenario 7).
        delegation: DelegationRules {
            max_depth: 1,
            allowed_agents: set(&["translation-agent"]),
        },
        eligible_agents: set(&["collections-agent"]),
    }
}

/// Writes keys, mandate config, consents and JWKS; returns the dataplane
/// and operator OIDC configuration.
/// The mock messaging provider's encryption key (synthetic).
pub fn messaging_key() -> DecryptionKey {
    DecryptionKey::from_bytes("mock-messaging-enc-1", [11u8; 32])
}

/// A copy of the reference tool registry in `dir`, signed by a tool signer
/// listed in `dir/tool-signers.json`; returns its path and digest.
pub fn signed_registry(dir: &Path) -> (PathBuf, String) {
    let registry = dir.join("agent-tools.yaml");
    let registry_bytes = std::fs::read(repo("tools/agent-tools.yaml")).unwrap();
    std::fs::write(&registry, &registry_bytes).unwrap();
    let tool_signer = SigningKey::from_bytes(&TOOL_SEED);
    let digest = format!("sha256:{:x}", Sha256::digest(&registry_bytes));
    let signature = tool_signer.sign(
        &[
            b"kavach-tool-registry-signature-v1:".as_slice(),
            digest.as_bytes(),
        ]
        .concat(),
    );
    std::fs::write(
        dir.join("agent-tools.yaml.sig"),
        json!({ "version": 1, "alg": "EdDSA", "kid": "tool-signer-1",
                "registry_sha256": digest, "signature": hex::encode(signature.to_bytes()) })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("tool-signers.json"),
        json!({ "signers": [{ "kid": "tool-signer-1", "roles": ["tool"],
                              "public_key": hex::encode(tool_signer.verifying_key().to_bytes()) }] })
        .to_string(),
    )
    .unwrap();
    (registry, digest)
}

/// The credential signing key, the providers' encryption keys and the
/// (synthetic) reference fixture.
pub fn credential_files(dir: &Path, keys: &Path) {
    std::fs::write(
        dir.join("references.json"),
        json!({ "references": [{ "tenant_id": "default", "subject_ref": SUBJECT,
            "destinations": { "whatsapp": "+910000000001", "sms": "+910000000001", "voice": "+910000000002" } }] })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("contact-preferences.json"),
        serde_json::to_string(&fixture_preferences()).unwrap(),
    )
    .unwrap();
    owner_only(
        &keys.join("kavach-credential-1.ed25519"),
        &hex::encode([5u8; 32]),
    );
    // Nothing listens on the discard port: "provider down" by default.
    write_providers(&dir.join("providers.json"), CLOSED_PORT, CLOSED_PORT);
}

/// A loopback endpoint nothing listens on (connection refused).
pub const CLOSED_PORT: &str = "http://127.0.0.1:9";

/// The voice provider's encryption key (synthetic).
pub fn voice_key() -> DecryptionKey {
    DecryptionKey::from_bytes("mock-voice-enc-1", [13u8; 32])
}

/// The providers file: encryption keys and endpoints.
pub fn write_providers(path: &Path, messaging: &str, voice: &str) {
    std::fs::write(
        path,
        json!({ "providers": [
            { "audience": "mock-messaging", "kid": "mock-messaging-enc-1",
              "x25519_public_key": hex::encode(messaging_key().recipient().public),
              "endpoint": messaging },
            { "audience": "mock-voice", "kid": "mock-voice-enc-1",
              "x25519_public_key": hex::encode(voice_key().recipient().public),
              "endpoint": voice },
        ]})
        .to_string(),
    )
    .unwrap();
}

/// The mandate, evidence and checkpoint keys (one key each, one job each).
fn signing_keys(keys: &Path) {
    owner_only(
        &keys.join("kavach-mandate-1.ed25519"),
        &hex::encode([1u8; 32]),
    );
    owner_only(
        &keys.join("kavach-evidence-1.ed25519"),
        &hex::encode([3u8; 32]),
    );
    owner_only(
        &keys.join("kavach-checkpoint-1.ed25519"),
        &hex::encode(CHECKPOINT_SEED),
    );
}

/// Seed of the fixture's checkpoint key (`kavach-checkpoint-1`).
pub const CHECKPOINT_SEED: [u8; 32] = [8u8; 32];

/// The mandate configuration (two tenants' issuer keys) and the consents.
fn write_mandates_and_consents(dir: &std::path::Path) {
    let other_tenant = SigningKey::from_bytes(&[3u8; 32])
        .verifying_key()
        .to_bytes();
    let lms = SigningKey::from_bytes(&[2u8; 32])
        .verifying_key()
        .to_bytes();
    let passport = |agent: &str| AgentPassport {
        agent_id: agent.into(),
        tenant_id: "default".into(),
        owner: "collections-ops".into(),
        allowed_purposes: set(&["loan_recovery"]),
        actions: set(&["read_fields", "send_reminder", "place_call", "propose_plan"]),
        data_fields: set(&["name", "overdue_amount", "loan_ref"]),
        ceilings: BTreeMap::from([("waiver_bps".to_string(), 1000)]),
    };
    std::fs::write(
        dir.join("mandates.json"),
        json!({
            "issuer_id": "kavach-test",
            "signing_kid": "kavach-mandate-1",
            "sor_issuers": [
                { "tenant_id": "default", "system": "lms", "kid": "lms-issuer-1", "public_key": hex::encode(lms) },
                { "tenant_id": "attack-other-tenant", "system": "lms", "kid": "lms-other-tenant-1", "public_key": hex::encode(other_tenant) },
            ],
            "templates": [template()],
            "passports": [passport("collections-agent"), passport("translation-agent")],
            "event_freshness_seconds": 300,
            "replay_window_seconds": 86400
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("consents.json"),
        serde_json::to_string(&fixture_consents()).unwrap(),
    )
    .unwrap();
}

/// The fixture's consents (`consents.json`).
fn fixture_consents() -> Vec<ConsentRecord> {
    let consent = |id: &str, subject: &str| ConsentRecord {
        consent_id: id.into(),
        tenant_id: "default".into(),
        subject_ref: subject.into(),
        purposes: set(&["loan_recovery"]),
        expires_at: Utc::now() + Duration::days(30),
        active: true,
        artefact: None,
    };
    vec![
        consent("C-7f3a", SUBJECT),
        consent("C-attack", ATTACK_SUBJECT),
    ]
}

/// The fixture's contact preferences (`contact-preferences.json`).
fn fixture_preferences() -> Vec<ContactPreferenceRecord> {
    let now = Utc::now();
    ["whatsapp", "sms", "voice"]
        .map(|channel| ContactPreferenceRecord {
            tenant_id: "default".into(),
            subject_ref: SUBJECT.into(),
            channel: channel.into(),
            status: ContactPreferenceStatus::Allowed,
            valid_from: now - Duration::days(1),
            expires_at: now + Duration::days(30),
        })
        .to_vec()
}

/// With a database, issuance and the gateway read consents and contact
/// preferences from it, never from the fixture files: post the fixture's
/// records as signed SoR authority updates, timed `at` on the stack clock.
/// A test that posts its own authority does not call this.
pub async fn seed_fixture_authority(state: &Arc<AppState>, tag: &str, at: DateTime<Utc>) {
    if !matches!(
        state.review_snapshot_store(),
        kavach_api::state::ReviewSnapshotBackend::Postgres(_)
    ) {
        return;
    }
    let mut issuer = InMemoryKeyProvider::new();
    issuer.insert_seed("lms-issuer-1", [2u8; 32]).unwrap();
    let stamp = at.timestamp_nanos_opt().unwrap_or_default();
    // A signed consent update carries an explicit artefact; the fixture
    // files keep the legacy shape.
    let with_artefact = |mut consent: ConsentRecord| {
        consent.artefact = Some(ConsentArtefactSubset {
            data_types: set(&["loan_account"]),
            valid_from: at - Duration::days(30),
            data_from: at - Duration::days(30),
            data_to: consent.expires_at,
            status: ConsentStatus::Active,
        });
        consent
    };
    let changes = fixture_consents()
        .into_iter()
        .map(with_artefact)
        .map(|c| {
            (
                format!("consent-{}", c.consent_id),
                AuthorityChange::Consent(c),
            )
        })
        .chain(fixture_preferences().into_iter().map(|p| {
            (
                format!("preference-{}", p.channel),
                AuthorityChange::ContactPreference(p),
            )
        }));
    for (name, change) in changes {
        let update_id = format!("fixture-{tag}-{stamp}-{name}");
        let event = AuthorityUpdateEvent {
            nonce: format!("nonce-{update_id}"),
            update_id,
            tenant_id: "default".into(),
            system: "lms".into(),
            occurred_at: at,
            change,
        };
        let token = kavach_mandate::jws::sign(
            &issuer,
            "lms-issuer-1",
            kavach_mandate::jws::TYP_AUTHORITY_UPDATE,
            &event,
        )
        .await
        .expect("signed authority update");
        let (status, body) = send(
            sor_router(state.clone()),
            "/v1/sor/authority-updates",
            &[],
            json!({ "event": token }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "seeding {name}: {body}");
    }
}

pub fn files(rate: u32) -> (DataplaneConfig, OidcConfig) {
    let dir = std::env::temp_dir().join(format!("kavach-dp-{}", uuid::Uuid::new_v4().simple()));
    let keys = dir.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    signing_keys(&keys);
    owner_only(&dir.join("pseudonym.key"), &hex::encode([6u8; 32]));
    credential_files(&dir, &keys);

    write_mandates_and_consents(&dir);
    let public = SigningKey::from_bytes(&IDP_SEED).verifying_key().to_bytes();
    std::fs::write(
        dir.join("jwks.json"),
        json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(public),
                           "kid": KID, "alg": "EdDSA", "use": "sig" }] })
        .to_string(),
    )
    .unwrap();
    let operator = OidcConfig {
        issuer: ISSUER.into(),
        audience: "kavach-api".into(),
        jwks: JwksSource::File(dir.join("jwks.json")),
        principal_claim: "sub".into(),
        groups_claim: "groups".into(),
        leeway_seconds: 30,
    };
    let (registry, digest) = signed_registry(&dir);

    let dataplane = DataplaneConfig {
        agent_oidc: OidcConfig {
            audience: "kavach-agents".into(),
            principal_claim: "azp".into(),
            ..operator.clone()
        },
        mandate_config: dir.join("mandates.json"),
        mandate_keys_dir: keys.clone(),
        evidence_keys_dir: keys.clone(),
        evidence_key_id: "kavach-evidence-1".into(),
        checkpoint_keys_dir: keys.clone(),
        checkpoint_key_id: "kavach-checkpoint-1".into(),
        checkpoint_interval_seconds: 60,
        checkpoint_stall_seconds: 600,
        subject_pseudonym_key: dir.join("pseudonym.key"),
        consents: dir.join("consents.json"),
        contact_preferences: Some(dir.join("contact-preferences.json")),
        tenant_id: "default".into(),
        agent_only: false,
        sor_rate_per_second: rate,
        tool_registry: registry,
        tool_registry_sha256: Some(digest),
        tool_signers: Some(dir.join("tool-signers.json")),
        credential_keys_dir: keys,
        credential_key_id: "kavach-credential-1".into(),
        providers: dir.join("providers.json"),
        references: dir.join("references.json"),
        reference_vault: None,
        provider_connect_timeout_ms: 500,
        provider_timeout_ms: 1500,
        provider_ca: None,
        ollama_endpoint: None,
        test_clock: None,
        dev_clock: None,
        hsm: None,
    };
    (dataplane, operator)
}

pub fn config(store: EvidenceStoreKind, insecure_dev: bool, rate: u32) -> ApiConfig {
    let (dataplane, operator) = files(rate);
    ApiConfig {
        require_hardening: false,
        review_snapshot_key_file: None,
        review_snapshot_previous_keys: Vec::new(),
        review_snapshot_key_id: kavach_api::config::DEFAULT_REVIEW_SNAPSHOT_KEY_ID.into(),
        pack_path: repo("packs/finance/v0.yaml"),
        model_path: repo("models/finance/credit-underwriting-v1.yaml"),
        hmac_secret: None,
        evidence_store: store,
        access_control: AccessControlKind::Cedar {
            policy_path: repo("crates/kavach-auth/policies/kavach.cedar"),
            entities_path: repo("crates/kavach-auth/policies/entities.example.json"),
        },
        tls: None,
        pack_sha256: None,
        bootstrap_pack: false,
        bootstrap_model: false,
        pack_signers: None,
        oidc: Some(operator),
        insecure_dev,
        mtls_principal_san: None,
        change_ttl_seconds: 3600,
        roles: kavach_api::RolesConfig::default(),
        migration_database_url: None,
        database_tls: kavach_api::DatabaseTls::development(),
        database_pool_size: kavach_api::DEFAULT_POOL_SIZE,
        credit_checkpoint: None,
        dataplane: Some(dataplane),
    }
}

pub async fn state(rate: u32) -> Arc<AppState> {
    Arc::new(
        AppState::from_config(&config(EvidenceStoreKind::Memory, true, rate))
            .await
            .expect("state"),
    )
}

pub async fn event(event_id: &str, record_ref: &str) -> String {
    event_at(event_id, record_ref, chrono::Utc::now()).await
}

/// A signed SoR event that occurred at `at` (tests with a test clock).
pub async fn event_at(
    event_id: &str,
    record_ref: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> String {
    let mut sor = InMemoryKeyProvider::new();
    sor.insert_seed("lms-issuer-1", [2u8; 32]).unwrap();
    let event = SorEvent {
        event_id: event_id.into(),
        tenant_id: "default".into(),
        system: "lms".into(),
        event_type: "loan.dpd30".into(),
        record_ref: record_ref.into(),
        subject_ref: SUBJECT.into(),
        principal: "nbfc-collections-system".into(),
        consent_refs: set(&["C-7f3a"]),
        assigned_agent: "collections-agent".into(),
        occurred_at: at,
        nonce: format!("n-{event_id}-{record_ref}"),
    };
    kavach_mandate::jws::sign(
        &sor,
        "lms-issuer-1",
        kavach_mandate::jws::TYP_SOR_EVENT,
        &event,
    )
    .await
    .unwrap()
}

/// Any system-of-record event, as an attacker or a system of record might
/// sign it: `forged` signs under the registered key id with another key.
pub struct AnyEvent<'a> {
    pub event_id: &'a str,
    pub event_type: &'a str,
    pub tenant_id: &'a str,
    pub subject_ref: &'a str,
    pub record_ref: &'a str,
    pub consent_refs: &'a [&'a str],
    pub assigned_agent: &'a str,
    pub at: chrono::DateTime<chrono::Utc>,
    pub key: EventKey,
}

/// Which key signs an [`AnyEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKey {
    /// `lms-issuer-1`, registered for this tenant.
    Registered,
    /// The registered key id with another key.
    Forged,
    /// `lms-other-tenant-1`, registered for another tenant's `lms`.
    AnotherTenants,
}

pub async fn any_event(e: &AnyEvent<'_>) -> String {
    let mut sor = InMemoryKeyProvider::new();
    let (kid, seed) = match e.key {
        EventKey::Registered => ("lms-issuer-1", [2u8; 32]),
        EventKey::Forged => ("lms-issuer-1", [77u8; 32]),
        EventKey::AnotherTenants => ("lms-other-tenant-1", [3u8; 32]),
    };
    sor.insert_seed(kid, seed).unwrap();
    let event = SorEvent {
        event_id: e.event_id.into(),
        tenant_id: e.tenant_id.into(),
        system: "lms".into(),
        event_type: e.event_type.into(),
        record_ref: e.record_ref.into(),
        subject_ref: e.subject_ref.into(),
        principal: "nbfc-collections-system".into(),
        consent_refs: set(e.consent_refs),
        assigned_agent: e.assigned_agent.into(),
        occurred_at: e.at,
        nonce: format!("n-{}", e.event_id),
    };
    kavach_mandate::jws::sign(&sor, kid, kavach_mandate::jws::TYP_SOR_EVENT, &event)
        .await
        .unwrap()
}

/// A signed revoking event (ADR-012: `loan.paid`, `loan.disputed`) about
/// `record_ref`, at `at`.
pub async fn revocation_at(
    event_id: &str,
    event_type: &str,
    record_ref: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> String {
    let mut sor = InMemoryKeyProvider::new();
    sor.insert_seed("lms-issuer-1", [2u8; 32]).unwrap();
    let event = SorEvent {
        event_id: event_id.into(),
        tenant_id: "default".into(),
        system: "lms".into(),
        event_type: event_type.into(),
        record_ref: record_ref.into(),
        subject_ref: SUBJECT.into(),
        principal: "nbfc-collections-system".into(),
        consent_refs: BTreeSet::new(),
        assigned_agent: String::new(),
        occurred_at: at,
        nonce: format!("n-{event_id}-{record_ref}"),
    };
    kavach_mandate::jws::sign(
        &sor,
        "lms-issuer-1",
        kavach_mandate::jws::TYP_SOR_EVENT,
        &event,
    )
    .await
    .unwrap()
}

pub async fn send(
    app: axum::Router,
    uri: &str,
    headers: &[(&str, String)],
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::post(uri).header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let response = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn issue(state: &Arc<AppState>, event_id: &str) -> String {
    issue_at(state, event_id, chrono::Utc::now()).await
}

pub async fn issue_at(
    state: &Arc<AppState>,
    event_id: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> String {
    let (status, body) = send(
        sor_router(state.clone()),
        "/v1/sor/events",
        &[],
        json!({ "event": event_at(event_id, "lms:loan/L-1", at).await }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["mandate_id"].as_str().unwrap().to_string()
}

pub fn read_fields(mandate_id: &str, request_id: &str) -> Value {
    json!({
        "tool": "read_fields",
        "mandate_id": mandate_id,
        "request_id": request_id,
        "params": {
            "subject_ref": SUBJECT,
            "requested_fields": ["name", "overdue_amount"]
        }
    })
}

// ---- Gateway harness: the real agent listener, gateway and mock provider ----

pub const NUMBER: &str = "+910000000001";

/// Today at `h`:00 IST.
pub fn ist_today(h: i64) -> DateTime<Utc> {
    let ist = chrono::FixedOffset::east_opt(5 * 3600 + 1800).unwrap();
    let date = Utc::now().with_timezone(&ist).date_naive();
    ist.from_local_datetime(&date.and_hms_opt(0, 0, 0).unwrap())
        .unwrap()
        .with_timezone(&Utc)
        + Duration::hours(h)
}

pub struct Gw {
    pub state: Arc<AppState>,
    pub clock: Arc<FakeClock>,
    pub provider: Arc<MockProvider>,
    pub mandate: String,
    /// Where the mock provider listens (a closed port when it is down).
    pub provider_url: String,
}

/// A production-shaped data plane (memory stores, `--insecure-dev` for the
/// test clock) whose `mock-messaging` provider is a real mock provider on
/// loopback, and whose subject resolves to `destination` on WhatsApp.
pub async fn gateway(destination: Option<&str>, provider_up: bool) -> Gw {
    gateway_on(config_for_gateway(), destination, provider_up).await
}

pub async fn gateway_on(
    api: kavach_api::ApiConfig,
    destination: Option<&str>,
    provider_up: bool,
) -> Gw {
    gateway_with(api, destination, provider_up, None).await
}

/// As [`gateway_on`]; the provider trusts `credential_key` (default: the
/// fixture's file credential key).
pub async fn gateway_with(
    mut api: kavach_api::ApiConfig,
    destination: Option<&str>,
    provider_up: bool,
    credential_key: Option<PublicKey>,
) -> Gw {
    let clock = Arc::new(FakeClock::synced_at(ist_today(11)));
    let credential_key = credential_key.unwrap_or_else(|| PublicKey {
        kid: "kavach-credential-1".into(),
        algorithm: KeyAlgorithm::Ed25519,
        bytes: ed25519_dalek::SigningKey::from_bytes(&[5u8; 32])
            .verifying_key()
            .to_bytes(),
    });
    let mut config = ProviderConfig::new(
        "mock-messaging",
        messaging_key(),
        KeySet::new([credential_key]),
    );
    config.hang = StdDuration::from_secs(4);
    let read = Arc::clone(&clock);
    let provider = MockProvider::new(config, Arc::new(move || read.now().utc));
    let endpoint = if provider_up {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = kavach_mock_provider::router(provider.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    } else {
        CLOSED_PORT.to_string()
    };

    let dp = api.dataplane.as_mut().unwrap();
    dp.test_clock = Some(TestClock(clock.clone()));
    write_providers(&dp.providers, &endpoint, CLOSED_PORT);
    let provider_url = endpoint.clone();
    let destinations = match destination {
        Some(d) => json!({ "whatsapp": d, "sms": d }),
        None => json!({ "voice": "+910000000002" }),
    };
    std::fs::write(
        &dp.references,
        json!({ "references": [{ "tenant_id": "default", "subject_ref": SUBJECT,
            "destinations": destinations }] })
        .to_string(),
    )
    .unwrap();
    let state = Arc::new(AppState::from_config(&api).await.expect("state"));
    seed_fixture_authority(&state, "gw", clock.now().utc).await;
    let mandate = issue_at(&state, "evt-gw", clock.now().utc).await;
    Gw {
        state,
        clock,
        provider,
        mandate,
        provider_url,
    }
}

pub fn config_for_gateway() -> kavach_api::ApiConfig {
    config(EvidenceStoreKind::Memory, true, 50)
}

/// Enables the encrypted D17 review projection in a fixture before startup.
pub fn enable_review_snapshots(api: &mut kavach_api::ApiConfig) {
    let path = api
        .dataplane
        .as_ref()
        .expect("gateway dataplane config")
        .providers
        .with_file_name("review-snapshot-test.key");
    std::fs::write(&path, "42".repeat(32)).expect("write test review key");
    api.review_snapshot_key_file = Some(path);
}

pub fn reminder(mandate: &str, request_id: &str) -> Value {
    json!({
        "mandate_id": mandate,
        "request_id": request_id,
        "params": {
            "subject_ref": SUBJECT,
            "channel": "whatsapp",
            "template_id": "emi_reminder_v1"
        }
    })
}

impl Gw {
    pub async fn call(&self, tool: &str, body: Value) -> (StatusCode, Value) {
        let (status, reply) = send(
            agent_router(self.state.clone()),
            &format!("/v1/tools/{tool}"),
            &[(
                "authorization",
                format!("Bearer {}", agent_token("collections-agent")),
            )],
            body,
        )
        .await;
        let text = reply.to_string();
        assert!(!text.contains("+91"), "destination leaked: {text}");
        assert!(!text.contains("eyJ"), "a token leaked: {text}");
        (status, reply)
    }

    /// The test clock's current time.
    pub fn clock_now(&self) -> DateTime<Utc> {
        self.clock.now().utc
    }

    pub async fn remind(&self, request_id: &str) -> (StatusCode, Value) {
        self.call("send_reminder", reminder(&self.mandate, request_id))
            .await
    }

    pub async fn stored_outcome(&self, request_id: &str) -> Option<(Outcome, Option<String>)> {
        let dp = self.state.dataplane().unwrap();
        let record = dp
            .core()
            .store()
            .get_by_request("default", "collections-agent", request_id)
            .await
            .unwrap()?;
        let credential = record.payload.credential_id?;
        dp.core()
            .outcome(&credential)
            .await
            .unwrap()
            .map(|o| (o.outcome, o.reason))
    }
}
