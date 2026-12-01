//! Authorization core scenarios (PRD acceptance 1, 2 partial, 3, 5; NFR-7),
//! with a real mandate issued from a signed system-of-record event.

mod common;

use common::*;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use kavach_dataplane::MandateVerifier as _;
use kavach_dataplane::{
    reconcile_revocations, AgentIdentity, AuthorizeConfig, AuthorizeCore, CommitStatus, Mode,
    ReconcileConfig, ToolCall,
};
use kavach_domain::mandate::{ContactPreferenceRecord, ContactPreferenceStatus, RevocationReason};
use kavach_domain::Decision;
use kavach_keys::{InMemoryKeyProvider, SubjectKeys};
use kavach_mandate::memory::{
    InMemoryConsentSource, InMemoryContactPreferenceSource, InMemoryEventBus, InMemoryMandateStore,
};
use kavach_mandate::{MandateDeps, MandateService};
use kavach_ports::agent_evidence::AgentEvidenceStore;
use kavach_ports::chain_record::{ChainRecord, ModelInvocationRole};
use kavach_ports::{SyncStatus, TaskTaintSource, TaskTaintStore, TimeSource};
use kavach_ports_testkit::agent_evidence::TestSigner;
use kavach_ports_testkit::{FakeClock, InMemoryReplayGuard};
use kavach_storage::{MemoryAgentEvidenceStore, MemoryTaskTaintStore};

type Service = MandateService<
    InMemoryKeyProvider,
    InMemoryReplayGuard,
    InMemoryConsentSource,
    InMemoryMandateStore,
    InMemoryEventBus,
    Clock,
>;

struct World {
    clock: Arc<FakeClock>,
    mandates: Arc<Service>,
    core: AuthorizeCore<Arc<Service>, MemoryAgentEvidenceStore>,
    sor: InMemoryKeyProvider,
    contact_preferences: InMemoryContactPreferenceSource,
}

fn world_with(signer: TestSigner) -> World {
    world_with_model_actions(signer, false)
}

fn model_world() -> World {
    world_with_model_actions(TestSigner::new("evidence-test", 9), true)
}

fn world_with_model_actions(signer: TestSigner, model_actions: bool) -> World {
    let clock = Arc::new(FakeClock::synced_at(ist(11, 0, 0)));
    let Setup {
        kavach,
        sor,
        consents,
        mut config,
    } = setup();
    if model_actions {
        for template in &mut config.templates {
            template.actions.insert("invoke_collections_model".into());
        }
        for passport in &mut config.passports {
            if passport.agent_id == "collections-agent" {
                passport.actions.insert("invoke_collections_model".into());
            }
        }
    }
    let mandates = Arc::new(
        MandateService::new(
            MandateDeps {
                keys: kavach,
                replay: InMemoryReplayGuard::new(),
                consents: InMemoryConsentSource::new(consents),
                store: InMemoryMandateStore::new(),
                events: InMemoryEventBus::new(),
                clock: Clock(Arc::clone(&clock)),
            },
            config,
        )
        .expect("valid config"),
    );
    let core = AuthorizeCore::new(
        Arc::clone(&mandates),
        Arc::new(MemoryAgentEvidenceStore::default()),
        common::tools(),
        SubjectKeys::from_secret([6u8; 32]),
        Box::new(signer),
        Box::new(Clock(Arc::clone(&clock))),
        AuthorizeConfig::default(),
    )
    .expect("core");
    World {
        clock,
        mandates,
        core,
        sor,
        contact_preferences: InMemoryContactPreferenceSource::new(["B-9382", "B-5511"].map(
            |borrower| ContactPreferenceRecord {
                tenant_id: TENANT.into(),
                subject_ref: format!("ref:borrower:{borrower}"),
                channel: "whatsapp".into(),
                status: ContactPreferenceStatus::Allowed,
                valid_from: ist(11, 0, 0) - Duration::days(1),
                expires_at: ist(11, 0, 0) + Duration::days(30),
            },
        ))
        .expect("valid contact preference fixtures"),
    }
}

fn world() -> World {
    world_with(TestSigner::new("evidence-test", 9))
}

impl World {
    async fn mandate_for(&self, borrower: &str) -> String {
        let token = event_token(&self.sor, borrower, self.clock.now().utc).await;
        self.mandates
            .issue_from_event(&token)
            .await
            .unwrap()
            .mandate
            .id
    }

    fn at(&self, t: DateTime<Utc>) {
        self.clock.advance(t - self.clock.now().utc);
    }
}

fn agent(id: &str) -> AgentIdentity {
    AgentIdentity {
        agent_id: id.into(),
        identity_key: format!("oidc:https://idp#{id}"),
    }
}

fn reminder(mandate_id: &str, request_id: &str) -> ToolCall {
    ToolCall {
        mandate_id: mandate_id.into(),
        action: "send_reminder".into(),
        request_id: request_id.into(),
        approval_id: None,
        execution_id: None,
        subject_ref: SUBJECT.into(),
        channel: Some("whatsapp".into()),
        waiver_bps: None,
        requested_fields: BTreeSet::new(),
        extra: BTreeMap::from([("template_id".to_string(), "emi_reminder_v1".to_string())]),
        violations: Vec::new(),
    }
}

#[tokio::test]
async fn every_sending_tool_retains_its_credential() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let actor = agent("collections-agent");
    let sending = w
        .core
        .tools()
        .tools()
        .filter(|tool| tool.trust == kavach_dataplane::tools::Trust::ExternalEffect);
    for tool in sending {
        let mut call = reminder(&mandate, &tool.name);
        match tool.name.as_str() {
            "send_reminder" => {}
            "place_call" => {
                call.action.clone_from(&tool.action);
                call.channel = Some("voice".into());
                call.extra = BTreeMap::from([("script_id".into(), "emi_call_v1".into())]);
            }
            name => panic!("add a valid authorization request for {name}"),
        }
        let decided = w.core.authorize(&actor, &call, Mode::Commit).await.unwrap();
        let grant = decided.grant.expect("sending allow has a grant");
        let record = decided.record.expect("sending allow has evidence");
        assert_eq!(
            record.payload.credential_id.as_deref(),
            Some(grant.credential_id.as_str())
        );
        assert!(record.payload.credential_expires_at.is_some());
    }
}

fn model_call(mandate_id: &str, request_id: &str, subject_ref: &str, action: &str) -> ToolCall {
    ToolCall {
        mandate_id: mandate_id.into(),
        action: action.into(),
        request_id: request_id.into(),
        approval_id: None,
        execution_id: None,
        subject_ref: subject_ref.into(),
        channel: None,
        waiver_bps: None,
        requested_fields: BTreeSet::new(),
        extra: BTreeMap::from([("prompt_digest".into(), "b".repeat(64))]),
        violations: Vec::new(),
    }
}

#[tokio::test]
async fn model_invocation_requires_mandate_passport_and_cedar_then_records_before_forward() {
    let w = model_world();
    let mandate = w.mandate_for("B-9382").await;
    let call = model_call(
        &mandate,
        "model-pass-1",
        SUBJECT,
        "invoke_collections_model",
    );
    let pin = format!("sha256:{}", "a".repeat(64));
    let appended = w
        .core
        .authorize_model_invocation(
            &agent("collections-agent"),
            &call,
            ModelInvocationRole::Collections,
            &pin,
        )
        .await
        .unwrap();

    assert!(
        appended.created,
        "the first authorized request owns forwarding"
    );
    assert_eq!(appended.record.payload.returned_decision, Decision::Pass);
    assert_eq!(appended.record.payload.mandate_chain, [mandate]);
    assert_eq!(appended.record.payload.model_digest, pin);
    let records = w.core.store().records(TENANT, 0).await.unwrap();
    assert!(matches!(
        records.as_slice(),
        [ChainRecord::ModelInvocation(_)]
    ));

    let replay = w
        .core
        .authorize_model_invocation(
            &agent("collections-agent"),
            &call,
            ModelInvocationRole::Collections,
            &format!("sha256:{}", "a".repeat(64)),
        )
        .await
        .unwrap();
    assert!(!replay.created, "replays may not forward again");
    assert_eq!(replay.record, appended.record);
}

#[tokio::test]
async fn model_invocation_refusals_are_signed_and_wrong_role_cannot_pass() {
    let w = model_world();
    let mandate = w.mandate_for("B-9382").await;
    let wrong_role = model_call(
        &mandate,
        "model-wrong-role",
        SUBJECT,
        "invoke_translation_model",
    );
    let pin = format!("sha256:{}", "a".repeat(64));
    let denied = w
        .core
        .authorize_model_invocation(
            &agent("collections-agent"),
            &wrong_role,
            ModelInvocationRole::Translation,
            &pin,
        )
        .await
        .unwrap();
    assert!(denied.created);
    assert_eq!(denied.record.payload.returned_decision, Decision::Block);
    assert!(denied
        .record
        .payload
        .signals
        .contains(&"passport_action_not_granted".into()));

    let invalid_mandate = model_call(
        "expired-mandate",
        "model-invalid-mandate",
        SUBJECT,
        "invoke_collections_model",
    );
    let denied = w
        .core
        .authorize_model_invocation(
            &agent("collections-agent"),
            &invalid_mandate,
            ModelInvocationRole::Collections,
            &pin,
        )
        .await
        .unwrap();
    assert!(denied.created);
    assert_eq!(denied.record.payload.returned_decision, Decision::Block);
    assert!(denied.record.payload.mandate_chain.is_empty());
    assert!(denied
        .record
        .payload
        .signals
        .contains(&"mandate_invalid".into()));
}

#[tokio::test]
async fn scenario1_reminder_at_11_ist_is_allowed_and_recorded() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let decided = w
        .core
        .authorize(
            &agent("collections-agent"),
            &reminder(&mandate, "r-1"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(decided.decision, Decision::Pass, "{:?}", decided.reasons);
    assert_eq!(decided.status, CommitStatus::Committed);
    let grant = decided.grant.expect("credential grant");
    let record = decided.record.expect("record");
    assert_eq!(
        record.payload.credential_id.as_deref(),
        Some(grant.credential_id.as_str())
    );
    assert_eq!(grant.send_by, Some(ist(19, 0, 0)), "window end");
    assert!(grant.expires_at <= ist(11, 0, 15));
    assert_eq!(record.payload.chain, vec![mandate.clone()]);
    assert!(record.payload.policy_versions.cedar.starts_with("sha256:"));
    assert_eq!(
        record.payload.policy_versions.tools.as_deref(),
        Some(w.core.tools().digest()),
        "the registry digest is recorded"
    );
    let text = serde_json::to_string(&record).unwrap();
    assert!(!text.contains("B-9382"), "no raw subject reference");

    // A retry returns the same decision and credential; no second slot.
    let again = w
        .core
        .authorize(
            &agent("collections-agent"),
            &reminder(&mandate, "r-1"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(again.status, CommitStatus::Replayed);
    assert_eq!(again.grant.unwrap().credential_id, grant.credential_id);
    // Same id, different content: conflict.
    let mut other = reminder(&mandate, "r-1");
    other.channel = Some("voice".into());
    let conflict = w
        .core
        .authorize(&agent("collections-agent"), &other, Mode::Commit)
        .await
        .unwrap();
    assert_eq!(conflict.status, CommitStatus::Conflict);
    assert!(conflict.grant.is_none());
}

/// NFR-7 boundaries, via pre-check (which reserves and records nothing).
#[tokio::test]
async fn contact_boundaries_at_08_00_and_19_00_ist() {
    let w = world();
    // Issued before the window opens, so only the window decides.
    w.at(ist(7, 0, 0));
    let mandate = w.mandate_for("B-9382").await;
    let cases = [
        (ist(7, 59, 59), Decision::Block),
        (ist(8, 0, 0), Decision::Pass),
        (ist(18, 59, 59), Decision::Pass),
        (ist(19, 0, 0), Decision::Block),
        (ist(19, 45, 0), Decision::Block),
    ];
    for (i, (t, expected)) in cases.into_iter().enumerate() {
        w.at(t);
        let decided = w
            .core
            .authorize(
                &agent("collections-agent"),
                &reminder(&mandate, &format!("b-{i}")),
                Mode::Precheck,
            )
            .await
            .unwrap();
        assert_eq!(decided.decision, expected, "{t}: {:?}", decided.reasons);
        assert_eq!(decided.status, CommitStatus::NotRecorded);
        assert!(decided.record.is_none() && decided.grant.is_none());
    }
    assert_eq!(w.core.prechecks(), 5);
    assert!(
        w.core.store().records(TENANT, 0).await.unwrap().is_empty(),
        "pre-checks are off the chain"
    );
}

#[tokio::test]
async fn scenario3_fourth_contact_in_a_day_is_blocked() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let a = agent("collections-agent");
    for i in 0..3 {
        let d = w
            .core
            .authorize(&a, &reminder(&mandate, &format!("c-{i}")), Mode::Commit)
            .await
            .unwrap();
        assert_eq!(d.decision, Decision::Pass);
    }
    let fourth = w
        .core
        .authorize(&a, &reminder(&mandate, "c-3"), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(fourth.decision, Decision::Block);
    assert!(
        fourth.reasons.iter().any(|r| r == "contact-daily-cap"),
        "{:?}",
        fourth.reasons
    );
    // The next IST day starts a new count.
    w.at(ist(11, 0, 0) + Duration::days(1));
    let next_day = w
        .core
        .authorize(&a, &reminder(&mandate, "c-4"), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(next_day.decision, Decision::Pass, "{:?}", next_day.reasons);
}

#[tokio::test]
async fn scenario5_other_subject_wrong_holder_and_revoked_mandates_are_blocked() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    w.mandate_for("B-5511").await;
    let mut other = reminder(&mandate, "s-1");
    other.subject_ref = "ref:borrower:B-5511".into();
    let d = w
        .core
        .authorize(&agent("collections-agent"), &other, Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block);
    assert!(
        d.reasons.iter().any(|r| r == "subject-binding"),
        "{:?}",
        d.reasons
    );

    let d = w
        .core
        .authorize(
            &agent("translator-agent"),
            &reminder(&mandate, "s-2"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block, "only the holder");

    w.mandates
        .revoke(TENANT, &mandate, RevocationReason::Dispute)
        .await
        .unwrap();
    let d = w
        .core
        .authorize(
            &agent("collections-agent"),
            &reminder(&mandate, "s-3"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block);
    assert_eq!(d.reasons, vec!["mandate_invalid"]);
    assert!(d.record.is_some(), "the refused attempt is recorded");
}

/// Item 5 taxonomy: an allowlist or reference-only violation found by the
/// registry is a recorded BLOCK (reason and parameter only); an action with
/// no registered tool is a malformed request.
#[tokio::test]
async fn registry_violations_are_recorded_blocks_and_unregistered_actions_are_invalid() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let request = |request_id: &str, channel: &str| {
        serde_json::from_value::<kavach_dataplane::ToolRequest>(serde_json::json!({
            "mandate_id": mandate,
            "request_id": request_id,
            "params": {
                "subject_ref": SUBJECT,
                "channel": channel,
                "template_id": "emi_reminder_v1",
            },
        }))
        .unwrap()
    };
    let a = agent("collections-agent");

    let ok = w
        .core
        .tools()
        .extract("send_reminder", request("x-1", "whatsapp"))
        .unwrap();
    assert_eq!(
        ok,
        reminder(&mandate, "x-1"),
        "extraction builds the same call"
    );

    let call = w
        .core
        .tools()
        .extract("send_reminder", request("x-2", "+919876543210"))
        .unwrap();
    let d = w.core.authorize(&a, &call, Mode::Commit).await.unwrap();
    assert_eq!(d.decision, Decision::Block);
    assert_eq!(d.status, CommitStatus::Committed);
    assert!(d.grant.is_none());
    assert_eq!(d.reasons[0], "value_not_allowed:channel", "{:?}", d.reasons);
    let record = d.record.expect("the violation is recorded");
    assert!(record.payload.params_mac.is_none());
    let text = serde_json::to_string(&record).unwrap();
    assert!(!text.contains("9876543210"), "{text}");

    let status = ToolCall {
        action: "update_status".into(),
        ..reminder(&mandate, "x-3")
    };
    let err = w
        .core
        .authorize(&a, &status, Mode::Commit)
        .await
        .unwrap_err();
    assert_eq!(err.class, kavach_ports::ErrorClass::Invalid);
    assert!(
        err.message.contains("no registered tool"),
        "{}",
        err.message
    );
}

#[tokio::test]
async fn scenario2_partial_raw_identifiers_are_blocked_without_a_trace() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let mut call = reminder(&mandate, "p-1");
    call.extra
        .insert("template_id".into(), "call me on +91 98765 43210".into());
    let d = w
        .core
        .authorize(&agent("collections-agent"), &call, Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block);
    assert!(
        d.reasons
            .iter()
            .any(|r| r == "raw_identifier:template_id:phone"),
        "{:?}",
        d.reasons
    );
    let record = d.record.unwrap();
    assert!(record.payload.params_mac.is_none());
    let text = serde_json::to_string(&record).unwrap();
    // Any form the number could leak in; a bare "98765" could also occur by
    // chance in the record's hex hashes and signature.
    for leak in ["98765 43210", "9876543210", "+91"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }

    // A raw value as the subject itself.
    let mut call = reminder(&mandate, "p-2");
    call.subject_ref = "9876543210".into();
    let d = w
        .core
        .authorize(&agent("collections-agent"), &call, Mode::Commit)
        .await
        .unwrap();
    assert!(d
        .reasons
        .iter()
        .any(|r| r == "reference_only_violation:subject_ref"));
    assert!(!serde_json::to_string(&d.record)
        .unwrap()
        .contains("9876543210"));
}

#[tokio::test]
async fn lost_time_or_evidence_blocks_without_a_credential() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    w.clock.set_sync(SyncStatus::Unsynced);
    let d = w
        .core
        .authorize(
            &agent("collections-agent"),
            &reminder(&mandate, "t-1"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block);
    assert!(d.reasons.iter().any(|r| r == "trusted_time_unavailable"));
    assert!(d.grant.is_none());

    // Evidence cannot be written: BLOCK-shaped, nothing recorded, no slot.
    let w = world_with(TestSigner::failing("evidence-test"));
    let mandate = w.mandate_for("B-9382").await;
    let d = w
        .core
        .authorize(
            &agent("collections-agent"),
            &reminder(&mandate, "t-2"),
            Mode::Commit,
        )
        .await
        .unwrap();
    assert_eq!(
        (d.decision, d.status),
        (Decision::Block, CommitStatus::Failed)
    );
    assert_eq!(d.reasons, vec!["dependency_unavailable"]);
    assert!(d.record.is_none() && d.grant.is_none());
}

#[tokio::test]
async fn plans_need_a_waiver_and_large_waivers_need_review() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let plan = |request_id: &str, waiver: Option<i64>| ToolCall {
        action: "propose_plan".into(),
        channel: None,
        waiver_bps: waiver,
        extra: BTreeMap::new(),
        ..reminder(&mandate, request_id)
    };
    let a = agent("collections-agent");
    let d = w
        .core
        .authorize(&a, &plan("w-1", None), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block, "missing waiver");
    let d = w
        .core
        .authorize(&a, &plan("w-2", Some(3500)), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::HumanReview);
    assert!(d.record.is_some(), "the review decision is recorded");
    assert!(
        d.record
            .as_ref()
            .unwrap()
            .payload
            .review_action_hash
            .as_deref()
            .is_some_and(|digest| digest.starts_with("sha256-action-v1:")),
        "the signed review decision carries its exact action digest"
    );
    assert!(d.grant.is_none(), "review is not an allow");
    let d = w
        .core
        .authorize(&a, &plan("w-3", Some(500)), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Pass);
    assert!(d.grant.is_none());
    let record = d.record.expect("proposal decision");
    assert_eq!(record.payload.send_by, None);
    assert_eq!(record.payload.credential_id, None);
    assert_eq!(record.payload.credential_expires_at, None);
}

#[tokio::test]
async fn server_derived_task_taint_escalates_critical_actions_and_is_signed() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    // Test-only stand-in for a registered user-content tool result. Production
    // tool-content classification remains a separate planned follow-up.
    let test_taint_store = MemoryTaskTaintStore::default();
    let first = test_taint_store
        .mark_tainted(
            common::TENANT,
            &mandate,
            TaskTaintSource::UserContent,
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(first.source, TaskTaintSource::UserContent);
    // A later clean/model response cannot replace or clear the first taint.
    let later = test_taint_store
        .mark_tainted(
            common::TENANT,
            &mandate,
            TaskTaintSource::GovernedModelOutput,
            Utc::now() + Duration::seconds(1),
        )
        .await
        .unwrap();
    assert_eq!(later, first);
    let task_tainted = test_taint_store
        .get_taint(common::TENANT, &mandate)
        .await
        .unwrap()
        .is_some();
    let plan = |request_id: &str| ToolCall {
        action: "propose_plan".into(),
        waiver_bps: Some(500),
        extra: BTreeMap::new(),
        ..reminder(&mandate, request_id)
    };
    let a = agent("collections-agent");

    let precheck = w
        .core
        .authorize_with_task_taint(&a, &plan("taint-precheck"), Mode::Precheck, task_tainted)
        .await
        .unwrap();
    assert_eq!(
        precheck.decision,
        Decision::HumanReview,
        "{:?}",
        precheck.reasons
    );
    assert!(precheck
        .reasons
        .iter()
        .any(|reason| reason == "task_tainted"));
    assert_eq!(precheck.status, CommitStatus::NotRecorded);

    let committed = w
        .core
        .authorize_with_task_taint(&a, &plan("taint-commit"), Mode::Commit, task_tainted)
        .await
        .unwrap();
    assert_eq!(
        committed.decision,
        Decision::HumanReview,
        "{:?}",
        committed.reasons
    );
    let record = committed.record.expect("signed decision record");
    assert_eq!(record.payload.policy_decision, Decision::HumanReview);
    assert!(record
        .payload
        .signals
        .iter()
        .any(|signal| signal == "task_tainted"));

    let mut outside_mandate = plan("taint-cannot-expand-subject");
    outside_mandate.subject_ref = "ref:borrower:B-5511".into();
    let refused = w
        .core
        .authorize_with_task_taint(&a, &outside_mandate, Mode::Precheck, task_tainted)
        .await
        .unwrap();
    assert_eq!(refused.decision, Decision::Block, "{:?}", refused.reasons);
}

#[tokio::test]
async fn exact_d17_release_lifts_only_the_recorded_review_and_keeps_policy_evidence() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let a = agent("collections-agent");
    let original = ToolCall {
        action: "propose_plan".into(),
        waiver_bps: Some(3500),
        ..reminder(&mandate, "approved-review")
    };
    let review = w.core.authorize(&a, &original, Mode::Commit).await.unwrap();
    let review = review.record.expect("review evidence");
    let mut approved = original.clone();
    approved.approval_id = Some("approval-test".into());
    approved.execution_id = Some("execution-test".into());
    let release = kavach_ports::ReviewReleaseRecord {
        tenant_id: review.payload.tenant_id.clone(),
        approval_id: "approval-test".into(),
        review_record_id: review.payload.record_id,
        execution_id: "execution-test".into(),
        action_hash: w.core.review_action_digest(&a, &approved).unwrap(),
        single_use_credential_id: "credential-test".into(),
        approver: "https://idp#reviewer".into(),
        released_at: w.clock.now().utc,
    };

    let decided = w
        .core
        .authorize_released(&a, &approved, &release)
        .await
        .unwrap();
    assert_eq!(decided.decision, Decision::Pass);
    let record = decided.record.expect("released action evidence");
    assert_eq!(record.payload.policy_decision, Decision::HumanReview);
    assert_eq!(record.payload.returned_decision, Decision::Pass);
    assert_eq!(
        record.payload.review_action_hash.as_deref(),
        Some(release.action_hash.as_str())
    );
    assert_eq!(record.payload.credential_id, None);
    assert_eq!(record.payload.credential_expires_at, None);
    assert!(decided.grant.is_none());

    let mut mismatched = approved;
    mismatched.execution_id = Some("execution-mismatch".into());
    let mut forged_release = release.clone();
    forged_release.execution_id = "execution-mismatch".into();
    forged_release.action_hash = format!("{}0", release.action_hash);
    let refused = w
        .core
        .authorize_released(&a, &mismatched, &forged_release)
        .await
        .unwrap();
    assert_eq!(refused.decision, Decision::HumanReview);
    assert!(refused.grant.is_none());
}

#[tokio::test]
async fn malformed_requests_are_invalid() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    for bad in ["", "has space", &"x".repeat(129)] {
        let err = w
            .core
            .authorize(
                &agent("collections-agent"),
                &reminder(&mandate, bad),
                Mode::Commit,
            )
            .await
            .unwrap_err();
        assert_eq!(err.class, kavach_ports::ErrorClass::Invalid);
    }
}

/// Forward-once ownership and outcomes (step 8a): only the call that
/// created the record may forward; an outcome is recorded once, with a
/// reason, and only for an allow.
#[tokio::test]
async fn only_the_creator_may_forward_and_outcomes_are_recorded_once() {
    use kavach_ports::agent_evidence::Outcome;
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let a = agent("collections-agent");
    let call = reminder(&mandate, "o-1");

    // Concurrent duplicates of one request: exactly one creator.
    let (r1, r2, r3, r4) = tokio::join!(
        w.core.authorize(&a, &call, Mode::Commit),
        w.core.authorize(&a, &call, Mode::Commit),
        w.core.authorize(&a, &call, Mode::Commit),
        w.core.authorize(&a, &call, Mode::Commit),
    );
    let all = [r1.unwrap(), r2.unwrap(), r3.unwrap(), r4.unwrap()];
    assert_eq!(all.iter().filter(|d| d.created()).count(), 1, "one creator");
    assert!(all.iter().all(|d| d.decision == Decision::Pass));
    let creator = all.iter().find(|d| d.created()).unwrap();
    let record = creator.record.clone().expect("record");
    let credential = creator.grant.clone().expect("grant").credential_id;
    assert_eq!(
        w.core.outcome(&credential).await.unwrap(),
        None,
        "nothing yet"
    );

    let written = w
        .core
        .record_outcome(&record, Outcome::Delivered, "provider_202")
        .await
        .unwrap();
    assert_eq!(written.reason.as_deref(), Some("provider_202"));
    assert_eq!(w.core.outcome(&credential).await.unwrap(), Some(written));
    assert!(
        w.core
            .record_outcome(&record, Outcome::Unknown, "timeout_after_send")
            .await
            .is_err(),
        "an outcome is recorded once and never replaced"
    );
    // A reason must be a code, never a value.
    let other = w
        .core
        .authorize(&a, &reminder(&mandate, "o-2"), Mode::Commit)
        .await
        .unwrap();
    assert!(w
        .core
        .record_outcome(
            other.record.as_ref().unwrap(),
            Outcome::Failed,
            "to +91 98765 43210"
        )
        .await
        .is_err());

    // No outcome for a refusal.
    w.at(ist(20, 0, 0));
    let late = w
        .core
        .authorize(&a, &reminder(&mandate, "o-3"), Mode::Commit)
        .await
        .unwrap();
    assert_eq!(late.decision, Decision::Block);
    let err = w
        .core
        .record_outcome(
            late.record.as_ref().unwrap(),
            Outcome::Delivered,
            "provider_202",
        )
        .await
        .unwrap_err();
    assert_eq!(err.class, kavach_ports::ErrorClass::Invalid);
}

/// A resolver that takes so long the deadline passes while it runs.
struct SlowResolver {
    clock: Arc<FakeClock>,
    by: Duration,
}

impl kavach_ports::ReferenceResolver for SlowResolver {
    fn resolve(
        &self,
        _tenant_id: &str,
        _subject_ref: &str,
        _channel: &str,
    ) -> impl std::future::Future<Output = Result<kavach_ports::Destination, kavach_ports::PortError>>
           + Send {
        self.clock.advance(self.by);
        std::future::ready(Ok(kavach_ports::Destination::new("+910000000001")))
    }

    fn describe(&self) -> String {
        "slow".into()
    }
}

/// Counts forwards; a forward must never happen in these tests.
#[derive(Default)]
struct CountingForwarder(std::sync::atomic::AtomicUsize);

impl kavach_dataplane::Forwarder for CountingForwarder {
    fn forward(
        &self,
        _provider: &str,
        _credential: &kavach_ports::TokenSecret,
    ) -> impl std::future::Future<Output = kavach_dataplane::ForwardResult> + Send {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::ready(kavach_dataplane::ForwardResult::Responded {
            status: 202,
            message_id: None,
        })
    }
}

type CapturedGatewayHeldRequest = (String, String, String, String, String);

#[derive(Default)]
struct LocalOnlyGatewayHeldAdapter {
    captured: std::sync::Mutex<Option<CapturedGatewayHeldRequest>>,
    response: std::sync::Mutex<Option<kavach_dataplane::ForwardResult>>,
}

impl kavach_dataplane::GatewayHeldForwarder for LocalOnlyGatewayHeldAdapter {
    fn forward_gateway_held<'a>(
        &'a self,
        provider: &'a str,
        request: &'a kavach_dataplane::GatewayHeldRequest<'a>,
    ) -> kavach_dataplane::GatewayHeldForwardFuture<'a> {
        Box::pin(async move {
            *self.captured.lock().unwrap() = Some((
                provider.to_string(),
                request.credential_id.to_string(),
                request.destination.expose().to_string(),
                request.channel.to_string(),
                request.template_id.to_string(),
            ));
            self.response.lock().unwrap().clone().unwrap_or(
                kavach_dataplane::ForwardResult::Responded {
                    status: 202,
                    message_id: Some("local-fake-1".into()),
                },
            )
        })
    }
}

#[tokio::test]
async fn selected_gateway_held_provider_uses_internal_broker_and_tokenless_adapter() {
    use kavach_ports::agent_evidence::Outcome;

    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let mut keys = InMemoryKeyProvider::new();
    keys.insert_seed("kavach-credential-1", [5u8; 32]).unwrap();
    let broker = kavach_credential::JoseCredentialBroker::new(
        keys,
        "kavach-credential-1",
        "kavach",
        BTreeMap::new(),
    );
    let normal_forwarder = CountingForwarder::default();
    let gateway_held_forwarder = LocalOnlyGatewayHeldAdapter::default();
    let providers = BTreeSet::from(["mock-messaging".to_string()]);
    let resolver = kavach_dataplane::FixtureResolver::from_json(&format!(
        r#"{{"references":[{{"tenant_id":"{TENANT}","subject_ref":"{SUBJECT}","destinations":{{"whatsapp":"+910000000001"}}}}]}}"#
    ))
    .unwrap();
    let dispatch = kavach_dataplane::GatewayHeldDispatch {
        providers: &providers,
        broker: &broker,
        forwarder: &gateway_held_forwarder,
    };
    let deps = kavach_dataplane::GatewayDeps {
        core: &w.core,
        resolver: &resolver,
        contact_preferences: &w.contact_preferences,
        broker: &broker,
        forwarder: &normal_forwarder,
        gateway_held: Some(&dispatch),
        approval_release: None,
        task_tainted: false,
        observer: &NoMetrics,
    };
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate.clone(),
        "request_id": "gateway-held-1",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();

    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();

    assert_eq!(reply.outcome, Some(Outcome::Delivered));
    assert_eq!(reply.provider_message_id.as_deref(), Some("local-fake-1"));
    assert_eq!(
        normal_forwarder.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the credential-accepting forwarder is bypassed for this configured provider"
    );
    let captured = gateway_held_forwarder
        .captured
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(
        !captured.1.is_empty(),
        "credential id is passed to the adapter"
    );
    assert_eq!(
        (
            captured.0.as_str(),
            captured.2.as_str(),
            captured.3.as_str(),
            captured.4.as_str()
        ),
        (
            "mock-messaging",
            "+910000000001",
            "whatsapp",
            "emi_reminder_v1"
        )
    );

    *gateway_held_forwarder.response.lock().unwrap() = Some(kavach_dataplane::ForwardResult::Lost);
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate,
        "request_id": "gateway-held-lost-response",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();
    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();
    assert_eq!(reply.outcome, Some(Outcome::Unknown));
    assert_eq!(reply.outcome_reason.as_deref(), Some("timeout_after_send"));
    assert_eq!(
        normal_forwarder.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the local tokenless adapter remains the only forwarder for the selected provider"
    );
}

struct NoMetrics;

impl kavach_dataplane::GatewayObserver for NoMetrics {
    fn call(&self, _: &str, _: Decision, _: Option<kavach_ports::agent_evidence::Outcome>) {}
    fn jti_conflict(&self) {}
    fn outcome_write_failed(&self) {}
}

/// Addition 2: a slow resolver or broker must not push a send past
/// `send_by`. Trusted time is re-checked just before forwarding; a passed
/// deadline is `not_executed` / `send_by_passed`, and nothing is sent.
#[tokio::test]
async fn a_send_that_would_land_after_send_by_is_not_executed() {
    use kavach_ports::agent_evidence::Outcome;
    let w = world();
    w.at(ist(18, 59, 50));
    let mandate = w.mandate_for("B-9382").await;
    let mut keys = InMemoryKeyProvider::new();
    keys.insert_seed("kavach-credential-1", [5u8; 32]).unwrap();
    let broker = kavach_credential::JoseCredentialBroker::new(
        keys,
        "kavach-credential-1",
        "kavach",
        BTreeMap::from([(
            "mock-messaging".to_string(),
            kavach_credential::DecryptionKey::from_bytes("enc", [11u8; 32]).recipient(),
        )]),
    );
    let forwarder = CountingForwarder::default();
    let resolver = SlowResolver {
        clock: Arc::clone(&w.clock),
        by: Duration::seconds(20),
    };
    let deps = kavach_dataplane::GatewayDeps {
        core: &w.core,
        resolver: &resolver,
        contact_preferences: &w.contact_preferences,
        broker: &broker,
        forwarder: &forwarder,
        gateway_held: None,
        approval_release: None,
        task_tainted: false,
        observer: &NoMetrics,
    };
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate,
        "request_id": "slow-1",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();
    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();
    assert_eq!(reply.decision, Decision::Pass, "allowed at 18:59:50");
    // The broker itself refuses a credential past send_by.
    assert_eq!(reply.outcome, Some(Outcome::NotExecuted));
    assert_eq!(reply.outcome_reason.as_deref(), Some("credential_refused"));

    // A slow broker: the credential is issued in time, the deadline passes
    // before the forward; the gateway's own re-check catches it.
    w.at(ist(18, 59, 50));
    let slow_broker = SlowBroker {
        inner: broker,
        clock: Arc::clone(&w.clock),
        by: Duration::seconds(15),
    };
    let fast = SlowResolver {
        clock: Arc::clone(&w.clock),
        by: Duration::zero(),
    };
    let deps = kavach_dataplane::GatewayDeps {
        core: &w.core,
        resolver: &fast,
        contact_preferences: &w.contact_preferences,
        broker: &slow_broker,
        forwarder: &forwarder,
        gateway_held: None,
        approval_release: None,
        task_tainted: false,
        observer: &NoMetrics,
    };
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate,
        "request_id": "slow-2",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();
    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();
    assert_eq!(reply.outcome, Some(Outcome::NotExecuted));
    assert_eq!(reply.outcome_reason.as_deref(), Some("send_by_passed"));
    assert_eq!(
        forwarder.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "never forwarded"
    );
}

/// A broker whose issuance takes `by` (the clock moves while it runs).
struct SlowBroker<B> {
    inner: B,
    clock: Arc<FakeClock>,
    by: Duration,
}

impl<B: kavach_ports::CredentialBroker> kavach_ports::CredentialBroker for SlowBroker<B> {
    async fn issue(
        &self,
        request: &kavach_ports::CredentialRequest<'_>,
    ) -> Result<kavach_ports::IssuedCredential, kavach_ports::PortError> {
        let issued = self.inner.issue(request).await;
        self.clock.advance(self.by);
        issued
    }

    fn revoke_by_mandate(
        &self,
        tenant_id: &str,
        mandate_id: &str,
    ) -> impl std::future::Future<Output = Result<u64, kavach_ports::PortError>> + Send {
        self.inner.revoke_by_mandate(tenant_id, mandate_id)
    }
}

/// A resolver that revokes the mandate while it resolves: the decision is
/// already recorded, the credential not yet minted (ADR-012 §5).
struct RevokingResolver {
    mandates: Arc<Service>,
    mandate: String,
}

impl kavach_ports::ReferenceResolver for RevokingResolver {
    fn resolve(
        &self,
        tenant_id: &str,
        _subject_ref: &str,
        _channel: &str,
    ) -> impl std::future::Future<Output = Result<kavach_ports::Destination, kavach_ports::PortError>>
           + Send {
        let (mandates, mandate, tenant) = (
            Arc::clone(&self.mandates),
            self.mandate.clone(),
            tenant_id.to_string(),
        );
        async move {
            mandates
                .revoke(&tenant, &mandate, RevocationReason::Payment)
                .await
                .expect("revoked");
            Ok(kavach_ports::Destination::new("+910000000001"))
        }
    }

    fn describe(&self) -> String {
        "revoking".into()
    }
}

/// Counts credentials minted.
struct CountingBroker<B> {
    inner: B,
    issued: std::sync::atomic::AtomicUsize,
}

impl<B: kavach_ports::CredentialBroker> kavach_ports::CredentialBroker for CountingBroker<B> {
    async fn issue(
        &self,
        request: &kavach_ports::CredentialRequest<'_>,
    ) -> Result<kavach_ports::IssuedCredential, kavach_ports::PortError> {
        self.issued
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.issue(request).await
    }

    fn revoke_by_mandate(
        &self,
        tenant_id: &str,
        mandate_id: &str,
    ) -> impl std::future::Future<Output = Result<u64, kavach_ports::PortError>> + Send {
        self.inner.revoke_by_mandate(tenant_id, mandate_id)
    }
}

/// ADR-012 §5: a mandate revoked after the decision was recorded but before
/// the credential is minted gets no credential, and nothing is sent; the
/// recorded allow ends `not_executed` / `mandate_revoked`.
#[tokio::test]
async fn a_mandate_revoked_after_the_decision_mints_nothing_and_sends_nothing() {
    use kavach_ports::agent_evidence::Outcome;
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let mut keys = InMemoryKeyProvider::new();
    keys.insert_seed("kavach-credential-1", [5u8; 32]).unwrap();
    let broker = CountingBroker {
        inner: kavach_credential::JoseCredentialBroker::new(
            keys,
            "kavach-credential-1",
            "kavach",
            BTreeMap::from([(
                "mock-messaging".to_string(),
                kavach_credential::DecryptionKey::from_bytes("enc", [11u8; 32]).recipient(),
            )]),
        ),
        issued: std::sync::atomic::AtomicUsize::new(0),
    };
    let forwarder = CountingForwarder::default();
    let resolver = RevokingResolver {
        mandates: Arc::clone(&w.mandates),
        mandate: mandate.clone(),
    };
    let deps = kavach_dataplane::GatewayDeps {
        core: &w.core,
        resolver: &resolver,
        contact_preferences: &w.contact_preferences,
        broker: &broker,
        forwarder: &forwarder,
        gateway_held: None,
        approval_release: None,
        task_tainted: false,
        observer: &NoMetrics,
    };
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate,
        "request_id": "revoked-1",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();
    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();
    assert_eq!(reply.decision, Decision::Pass, "allowed when decided");
    assert_eq!(reply.outcome, Some(Outcome::NotExecuted));
    assert_eq!(reply.outcome_reason.as_deref(), Some("mandate_revoked"));
    assert_eq!(
        broker.issued.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no credential"
    );
    assert_eq!(
        forwarder.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing sent"
    );
}

/// A signed revoking event (ADR-012) about `borrower`'s loan.
async fn revocation(
    sor: &InMemoryKeyProvider,
    borrower: &str,
    event_type: &str,
    event_id: &str,
    occurred_at: DateTime<Utc>,
) -> String {
    let event = kavach_domain::mandate::SorEvent {
        event_id: event_id.into(),
        tenant_id: TENANT.into(),
        system: "lms".into(),
        event_type: event_type.into(),
        record_ref: format!("lms:loan/{borrower}"),
        subject_ref: format!("ref:borrower:{borrower}"),
        principal: "nbfc-collections-system".into(),
        consent_refs: BTreeSet::new(),
        assigned_agent: String::new(),
        occurred_at,
        nonce: format!("n-{event_id}"),
    };
    kavach_mandate::jws::sign(
        sor,
        "lms-issuer-1",
        kavach_mandate::jws::TYP_SOR_EVENT,
        &event,
    )
    .await
    .unwrap()
}

/// ADR-012: a payment revokes the loan's live mandates and every mandate
/// delegated from them; a retry gets the stored result; the id reused for
/// other content, a forged, a stale or a non-revoking event is refused.
#[tokio::test]
async fn a_payment_event_revokes_the_loans_mandates_and_their_delegations() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let child = w
        .mandates
        .delegate(
            TENANT,
            &mandate,
            "collections-agent",
            "translator-agent",
            &kavach_domain::mandate::DelegationRequest {
                actions: common::set(&["read_fields"]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .mandate
        .id;
    w.at(ist(12, 0, 0));
    let paid = revocation(&w.sor, "B-9382", "loan.paid", "pay-1", w.clock.now().utc).await;
    assert!(kavach_mandate::is_revoking_event(&paid));
    let done = w.mandates.revoke_from_event(&paid).await.unwrap();
    assert_eq!(
        done.revoked,
        [mandate.clone(), child.clone()],
        "the root and its delegation"
    );
    assert!(!done.replayed);
    for id in [&mandate, &child] {
        assert!(
            w.mandates.verify(TENANT, id).await.is_err(),
            "{id} no longer authorises"
        );
    }

    // The same event again: the stored result, nothing revoked now.
    let repeat = w.mandates.revoke_from_event(&paid).await.unwrap();
    assert_eq!(
        (repeat.revoked, repeat.replayed),
        (done.revoked.clone(), true),
        "answered from the stored revocation"
    );
    let again = w
        .mandates
        .existing_revocation(&paid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((again.revoked, again.replayed), (done.revoked, true));
    // The id reused for another record: refused.
    let other = revocation(&w.sor, "B-1111", "loan.paid", "pay-1", w.clock.now().utc).await;
    let conflict = w.mandates.existing_revocation(&other).await.unwrap_err();
    assert!(
        conflict.message.contains("different content"),
        "{conflict:?}"
    );

    // Forged (another key), an old dispute (accepted: no maximum age), and not a revoking type.
    let mut other_keys = InMemoryKeyProvider::new();
    other_keys.insert_seed("lms-issuer-1", [99u8; 32]).unwrap();
    let forged = revocation(
        &other_keys,
        "B-9382",
        "loan.paid",
        "pay-2",
        w.clock.now().utc,
    )
    .await;
    assert!(
        w.mandates.revoke_from_event(&forged).await.is_err(),
        "forged"
    );
    // Forged, not stale: a revoking event has no maximum age (B1), so an
    // hour-old dispute is accepted; everything it could reach is already
    // revoked.
    let late = revocation(&w.sor, "B-9382", "loan.disputed", "pay-3", ist(11, 0, 0)).await;
    let accepted = w.mandates.revoke_from_event(&late).await.unwrap();
    assert!(
        accepted.revoked.is_empty(),
        "an hour-old dispute is accepted"
    );
    let wrong = revocation(&w.sor, "B-9382", "loan.dpd30", "pay-4", w.clock.now().utc).await;
    assert!(!kavach_mandate::is_revoking_event(&wrong));
    assert!(
        w.mandates.revoke_from_event(&wrong).await.is_err(),
        "loan.dpd30 does not revoke"
    );
}

/// ADR-012 §3: a revocation never reaches forward. A mandate issued after
/// the revoking event occurred (a new default after a payment) stays.
#[tokio::test]
async fn a_revocation_never_reaches_a_mandate_issued_after_it() {
    let w = world();
    let occurred = w.clock.now().utc;
    w.at(ist(11, 1, 0));
    let mandate = w.mandate_for("B-9382").await;
    // A payment that occurred a minute before the mandate was issued
    // (fresh enough to be accepted) does not revoke it.
    let paid = revocation(&w.sor, "B-9382", "loan.paid", "pay-old", occurred).await;
    let done = w.mandates.revoke_from_event(&paid).await.unwrap();
    assert!(done.revoked.is_empty(), "{done:?}");
    assert!(
        w.mandates.verify(TENANT, &mandate).await.is_ok(),
        "still live"
    );
}

/// ADR-012 §7: a revocation whose evidence record was never written (the
/// request that revoked could not write it) is recorded by the reconciler,
/// once settled, and never twice. The record names the loan only by its
/// keyed pseudonym, and the chain verifies.
#[tokio::test]
async fn the_reconciler_records_a_revocation_the_request_could_not() {
    let w = world();
    w.mandate_for("B-9382").await;
    w.at(ist(12, 0, 0));
    let paid = revocation(&w.sor, "B-9382", "loan.paid", "pay-1", w.clock.now().utc).await;
    // Revoked through the service alone: no evidence record yet.
    let done = w.mandates.revoke_from_event(&paid).await.unwrap();
    let store = w.core.store();
    assert_eq!(
        store
            .revocation_record(TENANT, "lms", "pay-1")
            .await
            .unwrap(),
        None
    );

    let config = ReconcileConfig::default();
    let pass =
        |watermark, now| reconcile_revocations(w.mandates.store(), &w.core, watermark, now, config);
    // Not settled yet: left to the request that made it.
    let first = pass(None, w.clock.now().utc).await;
    assert_eq!((first.checked, first.watermark), (0, None), "{first:?}");

    w.at(ist(12, 1, 0));
    let second = pass(None, w.clock.now().utc).await;
    assert_eq!(second.reconciled, ["pay-1"], "{second:?}");
    assert!(second.missing.is_empty() && second.error.is_none());
    assert_eq!(second.watermark, Some(done.stored.revoked_at));

    let record = store
        .revocation_record(TENANT, "lms", "pay-1")
        .await
        .unwrap()
        .expect("recorded");
    let p = &record.payload;
    assert_eq!(p.revoked, done.revoked);
    assert_eq!(p.revoked_at, done.stored.revoked_at);
    assert!(
        p.recorded_at > p.revoked_at,
        "written later, by the reconciler"
    );
    assert!(p.record_pseudonym.starts_with("psn:"));
    let json = serde_json::to_string(&record).unwrap();
    assert!(
        !json.contains("L-") && !json.contains("B-9382"),
        "no reference: {json}"
    );
    let records = store.records(TENANT, 0).await.unwrap();
    kavach_ports::agent_evidence::verify_chain(
        &records,
        &TestSigner::new("evidence-test", 9).keys(),
        None,
        &[],
        w.clock.now().utc,
    )
    .expect("the chain verifies");

    // The next pass sees it recorded and writes nothing.
    let third = pass(second.watermark, w.clock.now().utc).await;
    assert_eq!((third.checked, third.reconciled.len()), (1, 0), "{third:?}");
    assert_eq!(store.records(TENANT, 0).await.unwrap().len(), records.len());
}

/// A record that cannot be written is reported missing, and the watermark
/// never moves past it, so the next pass tries it again.
#[tokio::test]
async fn a_revocation_record_that_cannot_be_written_is_missing_and_retried() {
    let w = world_with(TestSigner::failing("evidence-test"));
    w.mandate_for("B-9382").await;
    w.at(ist(12, 0, 0));
    let paid = revocation(&w.sor, "B-9382", "loan.paid", "pay-1", w.clock.now().utc).await;
    w.mandates.revoke_from_event(&paid).await.unwrap();
    w.at(ist(12, 1, 0));
    let report = reconcile_revocations(
        w.mandates.store(),
        &w.core,
        None,
        w.clock.now().utc,
        ReconcileConfig::default(),
    )
    .await;
    assert_eq!(report.checked, 1);
    assert_eq!(report.missing.len(), 1, "{report:?}");
    assert_eq!(report.missing[0].0, "pay-1");
    assert!(report.reconciled.is_empty());
    assert_eq!(report.watermark, None, "not past what is missing");
}

// ---- K1-1 (ADR-013): agent risk state ----

use kavach_ports::agent_state::{AgentState, AgentStateChange, AgentStateStore};

async fn set_state(w: &World, agent: &str, to: AgentState, approved: Option<&str>) {
    w.core
        .store()
        .set(AgentStateChange {
            tenant_id: TENANT.into(),
            agent_id: agent.into(),
            to,
            reason_code: kavach_domain::ReasonCode::RogueBehaviour,
            note: "test".into(),
            changed_by: "ops-1".into(),
            approved_by: approved.map(String::from),
            change_request_id: None,
            at: w.clock.now().utc,
        })
        .await
        .expect("state set");
}

fn read(mandate_id: &str, request_id: &str) -> ToolCall {
    ToolCall {
        action: "read_fields".into(),
        channel: None,
        requested_fields: common::set(&["name"]),
        extra: BTreeMap::new(),
        ..reminder(mandate_id, request_id)
    }
}

async fn decide(w: &World, who: &str, call: &ToolCall) -> (Decision, Vec<String>) {
    let d = w
        .core
        .authorize(&agent(who), call, Mode::Commit)
        .await
        .unwrap();
    (d.decision, d.reasons)
}

/// ADR-013 §2: restricted reads within the mandate and does nothing with an
/// effect; the decision is a recorded BLOCK that says why.
#[tokio::test]
async fn a_restricted_agent_reads_but_cannot_contact_or_plan() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    set_state(&w, "collections-agent", AgentState::Restricted, None).await;

    let (d, why) = decide(&w, "collections-agent", &read(&mandate, "r-read")).await;
    assert_eq!(d, Decision::Pass, "{why:?}");
    assert!(
        why.contains(&"agent_state:restricted".to_string()),
        "{why:?}"
    );

    let (d, why) = decide(&w, "collections-agent", &reminder(&mandate, "r-send")).await;
    assert_eq!(d, Decision::Block);
    assert!(why.contains(&"agent-restricted".to_string()), "{why:?}");
    assert!(
        why.contains(&"agent_state:restricted".to_string()),
        "{why:?}"
    );
    assert!(
        w.core
            .store()
            .get_by_request(TENANT, "collections-agent", "r-send")
            .await
            .unwrap()
            .is_some(),
        "the refusal is recorded"
    );
}

/// ADR-013 §2: a quarantined agent does nothing, and its mandates are
/// suspended, not revoked: they work again, untouched, once it is reinstated.
#[tokio::test]
async fn a_quarantined_agent_does_nothing_and_its_mandates_wait() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    assert_eq!(
        decide(&w, "collections-agent", &reminder(&mandate, "r-1"))
            .await
            .0,
        Decision::Pass
    );

    set_state(&w, "collections-agent", AgentState::Quarantined, None).await;
    for (i, call) in [read(&mandate, "q-read"), reminder(&mandate, "q-send")]
        .iter()
        .enumerate()
    {
        let (d, why) = decide(&w, "collections-agent", call).await;
        assert_eq!(d, Decision::Block, "{i}");
        assert!(why.contains(&"agent-stopped".to_string()), "{why:?}");
        assert!(
            why.contains(&"agent_state:quarantined".to_string()),
            "{why:?}"
        );
    }
    // Nothing was written to the mandate: it still verifies as live.
    assert!(w.mandates.verify(TENANT, &mandate).await.is_ok());

    set_state(&w, "collections-agent", AgentState::Active, Some("ops-2")).await;
    let (d, why) = decide(&w, "collections-agent", &reminder(&mandate, "r-2")).await;
    assert_eq!(
        d,
        Decision::Pass,
        "reinstated, the same mandate works: {why:?}"
    );
    assert!(
        !why.iter().any(|r| r.starts_with("agent_state:")),
        "{why:?}"
    );
}

/// ADR-013 §2: a mandate delegated from a quarantined holder authorises
/// nothing while the parent is stopped, though its own holder is active; and
/// other agents are untouched.
#[tokio::test]
async fn a_delegation_is_suspended_while_its_parent_holder_is_stopped() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let child = w
        .mandates
        .delegate(
            TENANT,
            &mandate,
            "collections-agent",
            "translator-agent",
            &kavach_domain::mandate::DelegationRequest {
                actions: common::set(&["read_fields"]),
                data_fields: common::set(&["name"]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .mandate
        .id;
    let (d, why) = decide(&w, "translator-agent", &read(&child, "c-1")).await;
    assert_eq!(d, Decision::Pass, "{why:?}");

    set_state(&w, "collections-agent", AgentState::Quarantined, None).await;
    let (d, why) = decide(&w, "translator-agent", &read(&child, "c-2")).await;
    assert_eq!(d, Decision::Block);
    assert!(why.contains(&"agent-stopped".to_string()), "{why:?}");

    // A restricted parent restricts nobody else.
    set_state(&w, "collections-agent", AgentState::Active, Some("ops-2")).await;
    set_state(&w, "collections-agent", AgentState::Restricted, None).await;
    let (d, why) = decide(&w, "translator-agent", &read(&child, "c-3")).await;
    assert_eq!(d, Decision::Pass, "{why:?}");
}

/// ADR-013 §6: an agent stopped after the decision was recorded but before
/// the credential is minted gets no credential, and nothing is sent.
#[tokio::test]
async fn an_agent_stopped_after_the_decision_mints_nothing_and_sends_nothing() {
    use kavach_ports::agent_evidence::Outcome;
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let mut keys = InMemoryKeyProvider::new();
    keys.insert_seed("kavach-credential-1", [5u8; 32]).unwrap();
    let broker = CountingBroker {
        inner: kavach_credential::JoseCredentialBroker::new(
            keys,
            "kavach-credential-1",
            "kavach",
            BTreeMap::from([(
                "mock-messaging".to_string(),
                kavach_credential::DecryptionKey::from_bytes("enc", [11u8; 32]).recipient(),
            )]),
        ),
        issued: std::sync::atomic::AtomicUsize::new(0),
    };
    let forwarder = CountingForwarder::default();
    let resolver = QuarantiningResolver {
        store: Arc::clone(w.core.store()),
        agent: "collections-agent".into(),
        at: w.clock.now().utc,
    };
    let deps = kavach_dataplane::GatewayDeps {
        core: &w.core,
        resolver: &resolver,
        contact_preferences: &w.contact_preferences,
        broker: &broker,
        forwarder: &forwarder,
        gateway_held: None,
        approval_release: None,
        task_tainted: false,
        observer: &NoMetrics,
    };
    let request: kavach_dataplane::ToolRequest = serde_json::from_value(serde_json::json!({
        "mandate_id": mandate,
        "request_id": "stopped-1",
        "params": { "subject_ref": SUBJECT, "channel": "whatsapp", "template_id": "emi_reminder_v1" }
    }))
    .unwrap();
    let reply =
        kavach_dataplane::execute(&deps, &agent("collections-agent"), "send_reminder", request)
            .await
            .unwrap();
    assert_eq!(reply.decision, Decision::Pass, "allowed when decided");
    assert_eq!(reply.outcome, Some(Outcome::NotExecuted));
    assert_eq!(reply.outcome_reason.as_deref(), Some("agent_stopped"));
    assert_eq!(broker.issued.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(forwarder.0.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A resolver that quarantines the agent while it resolves: the decision is
/// recorded, the credential not yet minted.
struct QuarantiningResolver {
    store: Arc<MemoryAgentEvidenceStore>,
    agent: String,
    at: DateTime<Utc>,
}

impl kavach_ports::ReferenceResolver for QuarantiningResolver {
    fn resolve(
        &self,
        tenant_id: &str,
        _subject_ref: &str,
        _channel: &str,
    ) -> impl std::future::Future<Output = Result<kavach_ports::Destination, kavach_ports::PortError>>
           + Send {
        let (store, agent, at, tenant) = (
            Arc::clone(&self.store),
            self.agent.clone(),
            self.at,
            tenant_id.to_string(),
        );
        async move {
            store
                .set(AgentStateChange {
                    tenant_id: tenant,
                    agent_id: agent,
                    to: AgentState::Quarantined,
                    reason_code: kavach_domain::ReasonCode::RogueBehaviour,
                    note: "stopped mid-call".into(),
                    changed_by: "ops-1".into(),
                    approved_by: None,
                    change_request_id: None,
                    at,
                })
                .await
                .expect("quarantined");
            Ok(kavach_ports::Destination::new("+910000000001"))
        }
    }

    fn describe(&self) -> String {
        "quarantining".into()
    }
}

// ---- K1-2 (ADR-013 §4): every change of state is signed evidence ----

fn change_to(to: AgentState, by: &str, approved: Option<&str>, note: &str) -> AgentStateChange {
    AgentStateChange {
        tenant_id: TENANT.into(),
        agent_id: "collections-agent".into(),
        to,
        reason_code: kavach_domain::ReasonCode::CompromiseSuspected,
        note: note.into(),
        changed_by: by.into(),
        approved_by: approved.map(String::from),
        change_request_id: None,
        at: ist(11, 0, 0),
    }
}

/// A tightening is in force at once and recorded; the chain holds the
/// closed reason code and a digest of the note, never the note.
#[tokio::test]
async fn a_stop_is_recorded_without_the_operators_words() {
    let w = world();
    let note = "borrower Asha Verma called to complain";
    let done = w
        .core
        .change_agent_state(change_to(AgentState::Quarantined, "ops-1", None, note))
        .await
        .unwrap();
    assert_eq!(done.state.state, AgentState::Quarantined);
    let record = done.record.expect("recorded at once");
    assert!(done.record_error.is_none());
    let p = &record.payload;
    assert_eq!(p.change_no, 1);
    assert_eq!(
        (p.from_state, p.to_state),
        (AgentState::Active, AgentState::Quarantined)
    );
    assert_eq!(
        p.reason_code,
        kavach_domain::ReasonCode::CompromiseSuspected
    );
    assert!(p
        .reason_digest
        .as_deref()
        .is_some_and(|d| d.starts_with("mac:")));
    let json = serde_json::to_string(&record).unwrap();
    assert!(
        !json.contains("Asha") && !json.contains("complain"),
        "the note is not in the chain: {json}"
    );
    // The store keeps the text for the operator.
    assert_eq!(done.state.note, note);

    let records = w.core.store().records(TENANT, 0).await.unwrap();
    kavach_ports::agent_evidence::verify_chain(
        &records,
        &TestSigner::new("evidence-test", 9).keys(),
        None,
        &[],
        w.clock.now().utc,
    )
    .expect("a chain with an agent-state record verifies");
}

/// Authority is never given back without evidence: if the record cannot be
/// written, the loosening does not happen; a tightening stands, and says
/// its record is owed.
#[tokio::test]
async fn a_loosening_without_its_record_does_not_happen_but_a_stop_stands() {
    let w = world_with(TestSigner::failing("evidence-test"));
    // Tightening: in force, record owed.
    let done = w
        .core
        .change_agent_state(change_to(AgentState::Quarantined, "ops-1", None, ""))
        .await
        .unwrap();
    assert_eq!(done.state.state, AgentState::Quarantined);
    assert!(done.record.is_none() && done.record_error.is_some());
    // Loosening: refused, and the agent stays stopped.
    let err = w
        .core
        .change_agent_state(change_to(AgentState::Active, "ops-1", Some("ops-2"), ""))
        .await
        .unwrap_err();
    assert_ne!(err.class, kavach_ports::ErrorClass::Rejected, "{err}");
    let now = w
        .core
        .store()
        .states(TENANT, &["collections-agent".to_string()])
        .await
        .unwrap();
    assert_eq!(now["collections-agent"], AgentState::Quarantined);
}

/// The reconciler writes the record of a stop whose request could not, once
/// per change and in order, and then finds nothing missing.
#[tokio::test]
async fn the_reconciler_records_a_stop_the_request_could_not() {
    let w = world();
    let store = Arc::clone(w.core.store());
    // A stop that went through the store only (the record is owed).
    store
        .set(change_to(AgentState::Restricted, "ops-1", None, "first"))
        .await
        .unwrap();
    store
        .set(change_to(AgentState::Quarantined, "ops-1", None, "second"))
        .await
        .unwrap();
    assert!(store
        .agent_state_record(TENANT, "collections-agent", 1)
        .await
        .unwrap()
        .is_none());

    let config = kavach_dataplane::ReconcileConfig::default();
    // Too young: left to the request that made it.
    let early =
        kavach_dataplane::reconcile_agent_states(&w.core, None, ist(11, 0, 10), config).await;
    assert_eq!((early.checked, early.reconciled.len()), (0, 0), "{early:?}");

    w.at(ist(11, 5, 0));
    let first =
        kavach_dataplane::reconcile_agent_states(&w.core, None, w.clock.now().utc, config).await;
    assert_eq!(
        first.reconciled,
        ["collections-agent#1", "collections-agent#2"]
    );
    assert!(
        first.missing.is_empty() && first.error.is_none(),
        "{first:?}"
    );
    assert_eq!(first.watermark, Some(ist(11, 0, 0)));

    let one = store
        .agent_state_record(TENANT, "collections-agent", 1)
        .await
        .unwrap()
        .expect("written");
    assert!(
        one.payload.recorded_at > one.payload.changed_at,
        "later, by the reconciler"
    );
    let records = store.records(TENANT, 0).await.unwrap();
    kavach_ports::agent_evidence::verify_chain(
        &records,
        &TestSigner::new("evidence-test", 9).keys(),
        None,
        &[],
        w.clock.now().utc,
    )
    .expect("the chain verifies");

    let second = kavach_dataplane::reconcile_agent_states(
        &w.core,
        first.watermark,
        w.clock.now().utc,
        config,
    )
    .await;
    assert!(second.reconciled.is_empty(), "{second:?}");
    assert_eq!(store.records(TENANT, 0).await.unwrap().len(), records.len());
}

/// ADR-013 §2: a quarantine suspends a mandate, it does not extend it. One
/// that expired while its agent was stopped stays expired when the agent is
/// reinstated: authority comes back exactly as it was, no longer.
#[tokio::test]
async fn a_mandate_that_expired_while_its_agent_was_stopped_stays_expired() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    set_state(&w, "collections-agent", AgentState::Quarantined, None).await;
    // Past the mandate's seven days.
    w.at(ist(11, 0, 0) + Duration::days(8));
    set_state(&w, "collections-agent", AgentState::Active, Some("ops-2")).await;
    assert!(
        w.mandates.verify(TENANT, &mandate).await.is_err(),
        "reinstating did not revive an expired mandate"
    );
    let (d, why) = decide(&w, "collections-agent", &read(&mandate, "after-expiry")).await;
    assert_eq!(d, Decision::Block);
    assert!(why.contains(&"mandate_invalid".to_string()), "{why:?}");
}

/// AUTHZ-01: an agent that does not hold the mandate gets a plain BLOCK. No
/// review decision is signed, so nothing reaches the approval queue.
#[tokio::test]
async fn authz01_a_non_holder_over_the_ceiling_is_blocked_and_never_queued() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let plan = ToolCall {
        action: "propose_plan".into(),
        channel: None,
        waiver_bps: Some(3500),
        extra: BTreeMap::new(),
        ..reminder(&mandate, "authz01-non-holder")
    };
    let d = w
        .core
        .authorize(&agent("translator-agent"), &plan, Mode::Commit)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block, "{:?}", d.reasons);
    assert!(
        d.reasons.iter().any(|r| r == "no_matching_permit"),
        "{:?}",
        d.reasons
    );
    assert!(
        !d.reasons.iter().any(|r| r == "escalated"),
        "{:?}",
        d.reasons
    );
    assert!(d.grant.is_none());
    let record = d.record.expect("only the BLOCK record");
    assert_eq!(record.payload.policy_decision, Decision::Block);
    assert_eq!(record.payload.returned_decision, Decision::Block);
    assert!(
        record.payload.review_action_hash.is_none(),
        "no review digest"
    );
}

/// AUTHZ-01: a release is only an input. If Cedar no longer allows the action
/// with the approval (here the mandate was revoked after the review), the
/// release is refused with its own reason and nothing is minted.
#[tokio::test]
async fn authz01_a_release_cedar_no_longer_allows_is_blocked() {
    let w = world();
    let mandate = w.mandate_for("B-9382").await;
    let a = agent("collections-agent");
    let original = ToolCall {
        action: "propose_plan".into(),
        waiver_bps: Some(3500),
        ..reminder(&mandate, "authz01-revoked-review")
    };
    let review = w.core.authorize(&a, &original, Mode::Commit).await.unwrap();
    assert_eq!(review.decision, Decision::HumanReview);
    let review = review.record.expect("review evidence");
    let mut approved = original.clone();
    approved.approval_id = Some("approval-revoked".into());
    approved.execution_id = Some("execution-revoked".into());
    let release = kavach_ports::ReviewReleaseRecord {
        tenant_id: review.payload.tenant_id.clone(),
        approval_id: "approval-revoked".into(),
        review_record_id: review.payload.record_id,
        execution_id: "execution-revoked".into(),
        action_hash: w.core.review_action_digest(&a, &approved).unwrap(),
        single_use_credential_id: "credential-revoked".into(),
        approver: "https://idp#reviewer".into(),
        released_at: w.clock.now().utc,
    };
    w.mandates
        .revoke(TENANT, &mandate, RevocationReason::Dispute)
        .await
        .unwrap();

    let d = w
        .core
        .authorize_released(&a, &approved, &release)
        .await
        .unwrap();
    assert_eq!(d.decision, Decision::Block, "{:?}", d.reasons);
    assert!(
        d.reasons.iter().any(|r| r == "release_not_authorised"),
        "{:?}",
        d.reasons
    );
    assert!(d.grant.is_none(), "nothing is minted");
}
