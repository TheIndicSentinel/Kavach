//! Agent evidence stores against the shared contract (H5a-3b).

use std::sync::Arc;

use kavach_ports::agent_evidence::{Actor, AgentEvidenceStore, CommitResult, PolicyVersions};
use kavach_ports::chain_record::{
    ChainRecord, ModelInvocationDraft, ModelInvocationRecord, ModelInvocationRole,
    ModelOutcomeDraft, ModelOutcomeStatus,
};
use kavach_ports_testkit::agent_evidence::{conformance, request, TestSigner};
use kavach_ports_testkit::checkpoint_store;
use kavach_ports_testkit::FakeClock;
use kavach_storage::testing::isolated_database_urls;
use kavach_storage::{MemoryAgentEvidenceStore, StoragePool};

fn model_invocation_draft() -> ModelInvocationDraft {
    ModelInvocationDraft {
        tenant_id: "model-evidence-test".into(),
        partition_id: 0,
        actor: Actor {
            agent_id: "collections-agent".into(),
            identity_key: "oidc:https://idp#collections-agent".into(),
        },
        mandate_chain: vec!["mandate-model-1".into()],
        mandate_id: "mandate-model-1".into(),
        action: "invoke_collections_model".into(),
        request_id: "model-request-1".into(),
        subject_pseudonym: "psn:model-subject".into(),
        model_role: ModelInvocationRole::Collections,
        model_digest: format!("sha256:{}", "a".repeat(64)),
        prompt_digest: "b".repeat(64),
        policy_versions: PolicyVersions {
            cedar: "sha256:cedar".into(),
            cel: None,
            packs: Vec::new(),
            tools: Some("sha256:tools".into()),
            build: "storage-tests".into(),
        },
        policy_decision: kavach_domain::Decision::Pass,
        returned_decision: kavach_domain::Decision::Pass,
        signals: vec!["authorized".into()],
    }
}

fn model_outcome_draft(invocation: ModelInvocationRecord) -> ModelOutcomeDraft {
    ModelOutcomeDraft {
        invocation,
        status: ModelOutcomeStatus::Completed,
        response_digest: Some("c".repeat(64)),
        duration_ms: 1_250,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_store_meets_the_contract() {
    conformance(Arc::new(MemoryAgentEvidenceStore::default())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_store_meets_the_contract_as_the_runtime_role() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .expect("connect");
    conformance(Arc::new(pool.agent_evidence_store())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_checkpoint_store_meets_the_contract() {
    checkpoint_store::conformance(Arc::new(MemoryAgentEvidenceStore::default())).await;
}

#[tokio::test]
async fn memory_model_invocation_append_is_idempotent_and_shares_the_chain_head() {
    let store = MemoryAgentEvidenceStore::default();
    let signer = TestSigner::new("evidence-model-test", 12);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let draft = model_invocation_draft();
    let first = store
        .append_model_invocation(draft.clone(), &clock, &signer)
        .await
        .unwrap();
    let replay = store
        .append_model_invocation(draft.clone(), &clock, &signer)
        .await
        .unwrap();
    assert!(first.created);
    assert!(!replay.created);
    assert_eq!(first.record, replay.record);
    assert_eq!(first.record.payload.seq, 1);

    let mut conflicting = draft;
    conflicting.prompt_digest = "c".repeat(64);
    assert_eq!(
        store
            .append_model_invocation(conflicting, &clock, &signer)
            .await
            .unwrap_err()
            .class,
        kavach_ports::ErrorClass::Rejected
    );

    let records = store.records("model-evidence-test", 0).await.unwrap();
    assert!(matches!(
        records.as_slice(),
        [ChainRecord::ModelInvocation(_)]
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_memory_model_invocation_replay_has_one_forward_owner() {
    let store = Arc::new(MemoryAgentEvidenceStore::default());
    let signer = Arc::new(TestSigner::new("evidence-model-test", 12));
    let clock = Arc::new(FakeClock::synced_at(chrono::Utc::now()));
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let draft = model_invocation_draft();

    let spawn = |draft| {
        let store = Arc::clone(&store);
        let signer = Arc::clone(&signer);
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&barrier);
        tokio::spawn(async move {
            barrier.wait().await;
            store
                .append_model_invocation(draft, clock.as_ref(), signer.as_ref())
                .await
                .unwrap()
        })
    };
    let first = spawn(draft.clone());
    let second = spawn(draft);
    barrier.wait().await;
    let first = first.await.unwrap();
    let second = second.await.unwrap();

    assert_ne!(first.created, second.created);
    assert_eq!(first.record, second.record);
}

#[tokio::test]
async fn memory_model_outcome_append_is_idempotent_and_requires_its_invocation() {
    let store = MemoryAgentEvidenceStore::default();
    let signer = TestSigner::new("evidence-model-test", 12);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let invocation = store
        .append_model_invocation(model_invocation_draft(), &clock, &signer)
        .await
        .unwrap();
    let draft = model_outcome_draft(invocation.record);
    assert_eq!(
        MemoryAgentEvidenceStore::default()
            .append_model_outcome(draft.clone(), &clock, &signer)
            .await
            .unwrap_err()
            .class,
        kavach_ports::ErrorClass::Rejected
    );
    let first = store
        .append_model_outcome(draft.clone(), &clock, &signer)
        .await
        .unwrap();
    let replay = store
        .append_model_outcome(draft.clone(), &clock, &signer)
        .await
        .unwrap();
    assert_eq!(first, replay);
    assert_eq!(first.payload.seq, 2);

    let mut conflicting = draft;
    conflicting.response_digest = Some("d".repeat(64));
    assert_eq!(
        store
            .append_model_outcome(conflicting, &clock, &signer)
            .await
            .unwrap_err()
            .class,
        kavach_ports::ErrorClass::Rejected
    );
    assert!(matches!(
        store
            .records("model-evidence-test", 0)
            .await
            .unwrap()
            .as_slice(),
        [
            ChainRecord::ModelInvocation(_),
            ChainRecord::ModelOutcome(_)
        ]
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_checkpoint_store_meets_the_contract_as_the_runtime_role() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .expect("connect");
    checkpoint_store::conformance(Arc::new(pool.agent_evidence_store())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_model_invocation_append_is_idempotent_and_exportable_from_the_chain() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .expect("connect migrated database");
    let store = pool.agent_evidence_store();
    let signer = TestSigner::new("evidence-model-test", 12);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let draft = model_invocation_draft();
    let first = store
        .append_model_invocation(draft.clone(), &clock, &signer)
        .await
        .unwrap();
    let replay = store
        .append_model_invocation(draft, &clock, &signer)
        .await
        .unwrap();
    assert!(first.created);
    assert!(!replay.created);
    assert_eq!(first.record, replay.record);
    assert_eq!(first.record.payload.seq, 1);
    let outcome_draft = model_outcome_draft(first.record.clone());
    let outcome = store
        .append_model_outcome(outcome_draft.clone(), &clock, &signer)
        .await
        .unwrap();
    assert_eq!(outcome.payload.seq, 2);
    assert_eq!(
        store
            .append_model_outcome(outcome_draft, &clock, &signer)
            .await
            .unwrap(),
        outcome
    );
    let mut concurrent_draft = model_invocation_draft();
    concurrent_draft.request_id = "model-request-concurrent".into();
    let (left, right) = tokio::join!(
        store.append_model_invocation(concurrent_draft.clone(), &clock, &signer),
        store.append_model_invocation(concurrent_draft, &clock, &signer),
    );
    let left = left.unwrap();
    let right = right.unwrap();
    assert_ne!(left.created, right.created);
    assert_eq!(left.record, right.record);
    assert!(matches!(
        store
            .records("model-evidence-test", 0)
            .await
            .unwrap()
            .as_slice(),
        [
            ChainRecord::ModelInvocation(_),
            ChainRecord::ModelOutcome(_),
            ChainRecord::ModelInvocation(_)
        ]
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn checkpoints_are_append_only_even_for_their_owner() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .unwrap();
    // The conformance run leaves checkpoints behind to try to alter.
    checkpoint_store::conformance(Arc::new(pool.agent_evidence_store())).await;

    let statements = [
        "UPDATE evidence_checkpoints SET sig = 'x'",
        "DELETE FROM evidence_checkpoints",
        "TRUNCATE evidence_checkpoints",
    ];
    for statement in statements {
        let err = sqlx::query(statement)
            .execute(&pool.pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("permission denied"),
            "{statement}: {err}"
        );
    }
    let owner_pool = sqlx::PgPool::connect(&owner).await.unwrap();
    for statement in statements {
        let err = sqlx::query(statement)
            .execute(&owner_pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("append-only"),
            "{statement}: {err}"
        );
    }
    // The database itself refuses a second successor of the same checkpoint.
    let err = sqlx::query(
        "INSERT INTO evidence_checkpoints (tenant_id, partition_id, chain, seq, head_hash, \
            prev_checkpoint_hash, key_id, ts, hash, sig, payload) \
        SELECT tenant_id, partition_id, chain, seq + 1000, head_hash, prev_checkpoint_hash, \
            key_id, ts, hash || 'x', sig, payload FROM evidence_checkpoints LIMIT 1",
    )
    .execute(&owner_pool)
    .await
    .expect_err("fork");
    assert!(err.to_string().contains("duplicate key"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn evidence_is_append_only_even_for_its_owner() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .unwrap();
    let store = pool.agent_evidence_store();
    let signer = TestSigner::new("evidence-test", 9);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let mut req = request("immutable", "r-1", 3);
    req.draft.send_by = None;
    assert!(matches!(
        store.commit(req, &clock, &signer).await.unwrap(),
        CommitResult::Committed(_)
    ));

    let statements = [
        "UPDATE agent_decisions SET sig = 'x'",
        "DELETE FROM agent_decisions",
        "TRUNCATE agent_decisions",
        "UPDATE agent_decisions SET kind = 'mandate_revocation'",
        "UPDATE agent_outcomes SET outcome = 'failed'",
        "DELETE FROM agent_outcomes",
        "TRUNCATE agent_outcomes",
    ];
    // The runtime role has no privilege for any of them.
    for statement in statements {
        let err = sqlx::query(statement)
            .execute(&pool.pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("permission denied"),
            "{statement}: {err}"
        );
    }
    // Even the owner is stopped by the append-only triggers (UPDATE, DELETE
    // and TRUNCATE on records, the kind too; outcomes are empty, so check
    // records).
    let owner_pool = sqlx::PgPool::connect(&owner).await.unwrap();
    for statement in &statements[..4] {
        let err = sqlx::query(statement)
            .execute(&owner_pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("append-only"),
            "{statement}: {err}"
        );
    }
}

/// Resolutions of unknown outcomes (ADR-017) are append-only, even against
/// the table's owner: a written resolution cannot be changed or removed, and
/// the table cannot be truncated.
#[tokio::test(flavor = "multi_thread")]
async fn resolutions_are_append_only_even_for_their_owner() {
    use kavach_ports::agent_evidence::{sign_outcome, Outcome};
    use kavach_ports::outcome_resolution::{
        outcome_ref, sign_resolution, ResolutionDraft, ResolutionSource, ResolutionState,
    };
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .unwrap();
    let store = pool.agent_evidence_store();
    let signer = TestSigner::new("evidence-test", 9);
    let now = chrono::Utc::now();
    let clock = FakeClock::synced_at(now);
    let mut req = request("resolutions", "r-1", 3);
    req.draft.send_by = None;
    let CommitResult::Committed(record) = store.commit(req, &clock, &signer).await.unwrap() else {
        panic!("a new commit");
    };
    let credential = record.payload.credential_id.clone().expect("allow");
    let unknown = sign_outcome(
        "resolutions",
        &credential,
        &record.hash,
        Outcome::Unknown,
        "timeout_after_send",
        now,
        &signer,
    )
    .unwrap();
    store.record_outcome(unknown.clone()).await.unwrap();
    let resolution = sign_resolution(
        ResolutionDraft {
            tenant_id: "resolutions".into(),
            credential_id: credential,
            outcome_ref: outcome_ref(&unknown),
            state: ResolutionState::Ambiguous,
            source: ResolutionSource::Reconciler,
            reason: "no_answer_in_24h".into(),
            evidence_digest: None,
            resolved_by: None,
            approved_by: None,
        },
        now,
        &signer,
    )
    .unwrap();
    assert!(store.record_resolution(resolution).await.unwrap());

    let owner_pool = sqlx::PgPool::connect(&owner).await.unwrap();
    for statement in [
        "UPDATE agent_outcome_resolutions SET reason = 'x'",
        "DELETE FROM agent_outcome_resolutions",
        "TRUNCATE agent_outcome_resolutions",
    ] {
        let err = sqlx::query(statement)
            .execute(&owner_pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("append-only"),
            "{statement}: {err}"
        );
    }
}

/// A commit stopped by a unique key other than the request's (here: a
/// `credential_id` already used by a different request) is an error, never
/// treated as a retry of a stored record.
#[tokio::test(flavor = "multi_thread")]
async fn a_clash_on_another_key_is_an_error_not_a_retry() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .unwrap();
    let store = pool.agent_evidence_store();
    let signer = TestSigner::new("evidence-test", 9);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let mut first = request("clash", "r-1", 3);
    first.draft.send_by = None;
    assert!(matches!(
        store.commit(first, &clock, &signer).await.unwrap(),
        CommitResult::Committed(_)
    ));
    // A different request that reuses r-1's credential id.
    let mut second = request("clash", "r-2", 3);
    second.draft.send_by = None;
    second.credential_id = Some("cred-r-1".into());
    let err = store
        .commit(second, &clock, &signer)
        .await
        .expect_err("a different request must not be answered with r-1's record");
    assert_eq!(err.class, kavach_ports::ErrorClass::Unavailable, "{err:?}");
    // Nothing of it was kept: no record, no reserved slot.
    assert_eq!(store.records("clash", 0).await.unwrap().len(), 1);
}

/// A request refused for a raw phone number in a reference-only field is
/// recorded without the number or anything that reverses to it.
#[tokio::test]
async fn blocked_raw_identifier_leaves_no_trace_of_it() {
    use sha2::{Digest, Sha256};
    let phone = "9876543210";
    let keys = kavach_keys::SubjectKeys::from_secret([5u8; 32]);
    let store = MemoryAgentEvidenceStore::default();
    let signer = TestSigner::new("evidence-test", 9);
    let clock = FakeClock::synced_at(chrono::Utc::now());

    let mut req = request("privacy", "r-1", 3);
    req.draft.pre_commit_decision = kavach_domain::Decision::Block;
    // Reference-only violation: only the reason and field are recorded.
    req.draft.params_mac = None;
    req.binding.params_mac = None;
    req.draft.signals = vec!["reference_only_violation:recipient_ref".into()];
    req.draft.subject_pseudonym = keys.pseudonym("privacy", "ref:borrower:B-9382");
    req.binding.subject_pseudonym = req.draft.subject_pseudonym.clone();
    let CommitResult::Committed(record) = store.commit(req, &clock, &signer).await.unwrap() else {
        panic!("committed");
    };
    let text = serde_json::to_string(&*record).unwrap();
    assert!(!text.contains(phone), "raw number");
    assert!(
        !text.contains(&format!("{:x}", Sha256::digest(phone))),
        "unsalted hash"
    );
    assert!(
        !text.contains(&keys.params_mac("privacy", phone.as_bytes())),
        "MAC of the number"
    );
    assert!(!text.contains("B-9382"), "raw subject reference");
}

/// One row of the chain written directly by the owner, to probe the table's
/// constraints (R1b-1). `kind` is the column; `signed_kind` the payload's.
#[allow(clippy::too_many_arguments)]
async fn insert_row(
    pool: &sqlx::PgPool,
    seq: i64,
    kind: &str,
    signed_kind: &str,
    request_id: Option<&str>,
    source_system: Option<&str>,
    event_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    // A decision always carries an idempotency key (migration 030), so a
    // decision row without a request breaks only the request rule.
    sqlx::query(
        "INSERT INTO agent_decisions (tenant_id, partition_id, seq, record_id, prev_hash, \
            hash, sig, key_id, payload, kind, agent_id, request_id, idempotency_key, binding, \
            returned_decision, source_system, event_id) \
        VALUES ('kinds', 0, $1, $2, 'p', 'h', 's', 'k', $3, $4, $5, $6, \
            CASE WHEN $4 = 'agent_decision' THEN COALESCE($6, 'no-request') ELSE NULL END, \
            $7, $8, $9, $10)",
    )
    .bind(seq)
    .bind(format!("kinds-{seq}-{kind}-{}", event_id.unwrap_or("none")))
    .bind(serde_json::json!({ "kind": signed_kind }))
    .bind(kind)
    .bind(request_id.map(|_| "agent-1"))
    .bind(request_id)
    .bind(request_id.map(|_| serde_json::json!({})))
    .bind(request_id.map(|_| "PASS"))
    .bind(source_system)
    .bind(event_id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// A row of kind `agent_state` written directly by the owner (K1-2).
async fn insert_state_row(
    pool: &sqlx::PgPool,
    seq: i64,
    kind: &str,
    agent_id: Option<&str>,
    change_no: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO agent_decisions (tenant_id, partition_id, seq, record_id, prev_hash, \
            hash, sig, key_id, payload, kind, agent_id, state_change_no) \
        VALUES ('kinds', 0, $1, $2, 'p', 'h', 's', 'k', $3, $4, $5, $6)",
    )
    .bind(seq)
    .bind(format!("state-{seq}-{kind}"))
    .bind(serde_json::json!({ "kind": kind }))
    .bind(kind)
    .bind(agent_id)
    .bind(change_no)
    .execute(pool)
    .await
    .map(|_| ())
}

/// R1b-1: the chain holds more than one kind of record in one table. The
/// kinds change no grant and no trigger, every record still takes one
/// position, and each kind's required fields are enforced by the database.
#[tokio::test(flavor = "multi_thread")]
async fn record_kinds_keep_grants_triggers_and_one_record_per_position() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .unwrap();
    let owner_pool = sqlx::PgPool::connect(&owner).await.unwrap();

    grants_and_triggers_are_unchanged(&owner_pool).await;

    // A decision is written exactly as before, and is of kind agent_decision.
    let store = pool.agent_evidence_store();
    let signer = TestSigner::new("evidence-test", 9);
    let clock = FakeClock::synced_at(chrono::Utc::now());
    let mut req = request("kinds", "r-1", 3);
    req.draft.send_by = None;
    assert!(matches!(
        store.commit(req, &clock, &signer).await.unwrap(),
        CommitResult::Committed(_)
    ));
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM agent_decisions")
        .fetch_all(&owner_pool)
        .await
        .unwrap();
    assert_eq!(kinds, ["agent_decision"]);

    each_kind_is_enforced(&owner_pool).await;
    agent_state_records_are_enforced(&owner_pool).await;

    // A revocation record is append-only too, for the runtime role and owner.
    for statement in [
        "UPDATE agent_decisions SET event_id = 'x' WHERE kind = 'mandate_revocation'",
        "DELETE FROM agent_decisions WHERE kind = 'mandate_revocation'",
    ] {
        let err = sqlx::query(statement)
            .execute(&pool.pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("permission denied"),
            "{statement}: {err}"
        );
        let err = sqlx::query(statement)
            .execute(&owner_pool)
            .await
            .expect_err(statement);
        assert!(
            err.to_string().contains("append-only"),
            "{statement}: {err}"
        );
    }
}

/// The kinds changed no grant and no trigger: the runtime role may read and
/// append, nothing more, and both append-only triggers (plus the 040 HA
/// write guard) are in place.
async fn grants_and_triggers_are_unchanged(owner_pool: &sqlx::PgPool) {
    // The runtime role may read and append, nothing more.
    for (privilege, granted) in [
        ("SELECT", true),
        ("INSERT", true),
        ("UPDATE", false),
        ("DELETE", false),
        ("TRUNCATE", false),
    ] {
        let has: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('kavach_runtime', 'agent_decisions', $1)",
        )
        .bind(privilege)
        .fetch_one(owner_pool)
        .await
        .unwrap();
        assert_eq!(has, granted, "runtime {privilege}");
    }
    let mut triggers: Vec<String> = sqlx::query_scalar(
        "SELECT tgname::text FROM pg_trigger \
        WHERE tgrelid = 'agent_decisions'::regclass AND NOT tgisinternal",
    )
    .fetch_all(owner_pool)
    .await
    .unwrap();
    triggers.sort();
    // 040 adds the HA write guard to every runtime-writable table; it passes
    // every write unless active/passive fencing is enabled for the session.
    assert_eq!(
        triggers,
        [
            "agent_decisions_append_only",
            "agent_decisions_no_truncate",
            "kavach_active_write_guard"
        ]
    );
}

/// Each kind's required fields, the signed kind, one record per position and
/// one revocation record per event, enforced by the database.
async fn each_kind_is_enforced(owner_pool: &sqlx::PgPool) {
    let refused = |result: Result<(), sqlx::Error>, why: &str, expected: &str| {
        let err = result.expect_err(why).to_string();
        assert!(err.contains(expected), "{why}: {err}");
    };
    let rev = "mandate_revocation";
    refused(
        insert_row(
            owner_pool,
            2,
            "agent_decision",
            "agent_decision",
            None,
            None,
            None,
        )
        .await,
        "a decision without its request",
        "agent_records_decision_fields",
    );
    refused(
        insert_row(
            owner_pool,
            2,
            rev,
            rev,
            Some("r-2"),
            Some("lms"),
            Some("e-1"),
        )
        .await,
        "a revocation carrying decision fields",
        "agent_records_revocation_fields",
    );
    refused(
        insert_row(owner_pool, 2, rev, rev, None, None, None).await,
        "a revocation without its event",
        "agent_records_revocation_fields",
    );
    refused(
        insert_row(
            owner_pool,
            2,
            rev,
            "agent_decision",
            None,
            Some("lms"),
            Some("e-1"),
        )
        .await,
        "a column kind other than the signed kind",
        "agent_records_kind_is_signed",
    );
    refused(
        insert_row(
            owner_pool,
            2,
            "agent_taint",
            "agent_taint",
            None,
            Some("lms"),
            Some("e-1"),
        )
        .await,
        "a kind this schema does not know",
        "agent_records_kind_known",
    );
    refused(
        insert_row(owner_pool, 1, rev, rev, None, Some("lms"), Some("e-1")).await,
        "a second record at a taken position",
        "duplicate key",
    );
    insert_row(owner_pool, 2, rev, rev, None, Some("lms"), Some("e-1"))
        .await
        .expect("a revocation record");
    refused(
        insert_row(owner_pool, 3, rev, rev, None, Some("lms"), Some("e-1")).await,
        "a second record for one event",
        "agent_records_one_per_revocation_event",
    );
    insert_row(owner_pool, 3, rev, rev, None, Some("lms"), Some("e-2"))
        .await
        .expect("another event, another record");
}

/// K1-2: agent-state records are identified by agent and change number, one
/// record per change, enforced by the database.
async fn agent_state_records_are_enforced(owner_pool: &sqlx::PgPool) {
    let refused = |result: Result<(), sqlx::Error>, why: &str, expected: &str| {
        let err = result.expect_err(why).to_string();
        assert!(err.contains(expected), "{why}: {err}");
    };
    refused(
        insert_state_row(owner_pool, 4, "agent_state", Some("agent-1"), None).await,
        "an agent-state record without its change number",
        "agent_records_state_fields",
    );
    refused(
        insert_state_row(owner_pool, 4, "agent_state", None, Some(1)).await,
        "an agent-state record without its agent",
        "agent_records_state_fields",
    );
    refused(
        insert_state_row(
            owner_pool,
            4,
            "mandate_revocation",
            Some("agent-1"),
            Some(1),
        )
        .await,
        "a change number on a record that is not an agent-state record",
        "agent_records_change_no_only_for_states",
    );
    insert_state_row(owner_pool, 4, "agent_state", Some("agent-1"), Some(1))
        .await
        .expect("an agent-state record");
    refused(
        insert_state_row(owner_pool, 5, "agent_state", Some("agent-1"), Some(1)).await,
        "a second record for one change",
        "agent_records_one_per_state_change",
    );
    insert_state_row(owner_pool, 5, "agent_state", Some("agent-1"), Some(2))
        .await
        .expect("the next change, its own record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_store_keeps_agent_states_to_the_contract() {
    kavach_ports_testkit::agent_state_store::conformance(Arc::new(
        MemoryAgentEvidenceStore::default(),
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_store_keeps_agent_states_to_the_contract_and_the_database_holds_the_rules() {
    let Some((owner, runtime)) = isolated_database_urls().await else {
        return;
    };
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .expect("connect");
    kavach_ports_testkit::agent_state_store::conformance(Arc::new(pool.agent_evidence_store()))
        .await;

    // The runtime role holds UPDATE on the table, and still cannot undo a
    // revocation, delete a row, or approve its own change: the database says so.
    let raw = sqlx::PgPool::connect(&runtime).await.expect("raw");
    let revoked = "walks-the-ladder";
    let undo = sqlx::query("UPDATE agent_states SET state = 'active' WHERE agent_id = $1")
        .bind(revoked)
        .execute(&raw)
        .await;
    assert!(undo.is_err(), "a revoked agent was changed by SQL");
    let delete = sqlx::query("DELETE FROM agent_states WHERE agent_id = $1")
        .bind(revoked)
        .execute(&raw)
        .await;
    assert!(delete.is_err(), "a row was deleted");
    let self_approved = sqlx::query(
        "UPDATE agent_states SET state = 'active', changed_by = 'x', approved_by = 'x' \
         WHERE agent_id = 'racer'",
    )
    .execute(&raw)
    .await;
    assert!(self_approved.is_err(), "an agent approved its own change");
}
