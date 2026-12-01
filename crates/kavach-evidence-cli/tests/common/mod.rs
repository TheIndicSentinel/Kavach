//! A small, fixed run of the agent chain: four records, two outcomes and
//! two checkpoints (and, for bundle format 2, a revocation and a third
//! checkpoint), signed with test-only keys. Everything is
//! deterministic (fixed keys and times), so the bundle written from it is
//! byte-for-byte reproducible.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use kavach_domain::Decision;
use kavach_ports::agent_evidence::{
    seal, sign_outcome, Actor, AgentDecisionPayload, AgentDecisionRecord, EvidenceSigner, Outcome,
    OutcomeRecord, PolicyVersions, TimeSync, GENESIS, HASH_ALG_V2, KIND_AGENT_DECISION,
};
use kavach_ports::bundle::Exporter;
use kavach_ports::chain_record::{
    seal_agent_state, seal_model_invocation, seal_model_outcome, seal_revocation, AgentStateDraft,
    ChainRecord, ModelInvocationDraft, ModelInvocationRole, ModelOutcomeDraft, ModelOutcomeStatus,
    RevocationDraft, RevocationRecord,
};
use kavach_ports::checkpoint::{sign_checkpoint, Checkpoint, Head, Scope, CHAIN_AGENT_DECISIONS};
use kavach_ports::outcome_resolution::{
    outcome_ref, sign_resolution, ResolutionDraft, ResolutionRecord, ResolutionSource,
    ResolutionState,
};
use kavach_ports::{KeyAlgorithm, PortError, PublicKey, SyncStatus, TrustedNow};

pub const TENANT: &str = "default";
pub const SCOPE: Scope<'static> = Scope {
    tenant_id: TENANT,
    partition_id: 0,
    chain: CHAIN_AGENT_DECISIONS,
};

pub struct Key(pub &'static str, pub SigningKey);

impl EvidenceSigner for Key {
    fn key_id(&self) -> &str {
        self.0
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PortError> {
        Ok(self.1.sign(message).to_bytes().to_vec())
    }
}

pub fn evidence_key() -> Key {
    Key("kavach-evidence-kat", SigningKey::from_bytes(&[41u8; 32]))
}

pub fn checkpoint_key() -> Key {
    Key("kavach-checkpoint-kat", SigningKey::from_bytes(&[42u8; 32]))
}

pub fn export_key() -> Key {
    Key("export-kat-1", SigningKey::from_bytes(&[43u8; 32]))
}

/// The public halves, as an operator would supply them to a verifier.
pub fn public_keys() -> BTreeMap<String, PublicKey> {
    [evidence_key(), checkpoint_key(), export_key()]
        .into_iter()
        .map(|key| {
            (
                key.0.to_string(),
                PublicKey {
                    kid: key.0.into(),
                    algorithm: KeyAlgorithm::Ed25519,
                    bytes: key.1.verifying_key().to_bytes(),
                },
            )
        })
        .collect()
}

pub fn t0() -> DateTime<Utc> {
    // 11:00 IST on 2 Oct 2026.
    Utc.with_ymd_and_hms(2026, 10, 2, 5, 30, 0).unwrap()
}

fn synced() -> TimeSync {
    TimeSync {
        status: "synced".into(),
        max_error_ms: Some(12),
    }
}

fn payload(seq: i64, prev: &str, decision: Decision) -> AgentDecisionPayload {
    let allow = decision == Decision::Pass;
    let ts = t0() + Duration::seconds(seq * 10);
    AgentDecisionPayload {
        record_id: format!("adr:{TENANT}:0:{seq}"),
        tenant_id: TENANT.into(),
        partition_id: 0,
        seq,
        prev_hash: prev.into(),
        kind: KIND_AGENT_DECISION.into(),
        hash_alg: HASH_ALG_V2.into(),
        key_id: evidence_key().0.into(),
        actor: Actor {
            agent_id: "collections-agent".into(),
            identity_key: "oidc:https://idp.example/realms/kavach#collections-agent".into(),
        },
        chain: vec!["ma-kat-root".into()],
        mandate_id: "ma-kat-root".into(),
        purpose: "loan_recovery".into(),
        consent_refs: vec!["C-kat-1".into()],
        action: "send_reminder".into(),
        request_id: format!("kat-{seq}"),
        subject_pseudonym: "psn:5b1f0a7c9d2e4f60".into(),
        params_mac: allow.then(|| "mac:9a8b7c6d5e4f3021".into()),
        review_action_hash: None,
        policy_versions: PolicyVersions {
            cedar: "sha256:cedar-kat".into(),
            cel: None,
            packs: vec![],
            tools: Some("sha256:tools-kat".into()),
            build: "kat".into(),
        },
        signals: if allow {
            vec!["authorized".into()]
        } else {
            vec!["raw_identifier".into()]
        },
        pre_commit_decision: decision,
        policy_decision: decision,
        returned_decision: decision,
        obligations: vec![],
        credential_id: allow.then(|| format!("cred-{seq}")),
        credential_expires_at: allow.then(|| ts + Duration::seconds(15)),
        send_by: allow.then(|| t0() + Duration::hours(8)),
        time_sync: synced(),
        ts,
    }
}

/// Records 1, 3 and 4 are allows; record 2 is a block.
pub fn records() -> Vec<AgentDecisionRecord> {
    let key = evidence_key();
    let mut prev = GENESIS.to_string();
    [
        Decision::Pass,
        Decision::Block,
        Decision::Pass,
        Decision::Pass,
    ]
    .into_iter()
    .zip(1..)
    .map(|(decision, seq)| {
        let record = seal(payload(seq, &prev, decision), &key).unwrap();
        prev.clone_from(&record.hash);
        record
    })
    .collect()
}

/// Record 1 was delivered, record 3's result is unknown, and record 4 has
/// no outcome at all.
pub fn outcomes(records: &[AgentDecisionRecord]) -> Vec<OutcomeRecord> {
    let key = evidence_key();
    let outcome = |index: usize, outcome, reason| {
        let record = &records[index];
        sign_outcome(
            TENANT,
            record.payload.credential_id.as_deref().unwrap(),
            &record.hash,
            outcome,
            reason,
            record.payload.ts + Duration::seconds(2),
            &key,
        )
        .unwrap()
    };
    vec![
        outcome(0, Outcome::Delivered, "provider_202"),
        outcome(2, Outcome::Unknown, "timeout_after_send"),
    ]
}

/// Bundle format 4's run: record 1 delivered, and the results of records 3
/// and 4 both `unknown` (so there are two outcomes to resolve; record 4 has
/// one here, unlike the format 3 run).
pub fn outcomes_v4(records: &[AgentDecisionRecord]) -> Vec<OutcomeRecord> {
    let key = evidence_key();
    let outcome = |index: usize, outcome, reason| {
        let record = &records[index];
        sign_outcome(
            TENANT,
            record.payload.credential_id.as_deref().unwrap(),
            &record.hash,
            outcome,
            reason,
            record.payload.ts + Duration::seconds(2),
            &key,
        )
        .unwrap()
    };
    vec![
        outcome(0, Outcome::Delivered, "provider_202"),
        outcome(2, Outcome::Unknown, "timeout_after_send"),
        outcome(3, Outcome::Unknown, "provider_503"),
    ]
}

/// A 64-hex value of the right shape for a resolution's evidence digest.
pub fn digest_of(what: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(what.as_bytes()))
}

/// A signed resolution of `outcome`, `minutes` after it, with the evidence
/// key.
pub fn resolution_of(
    outcome: &OutcomeRecord,
    (state, source): (ResolutionState, ResolutionSource),
    evidence: Option<&str>,
    people: (Option<&str>, Option<&str>),
    minutes: i64,
) -> ResolutionRecord {
    sign_resolution(
        ResolutionDraft {
            tenant_id: outcome.tenant_id.clone(),
            credential_id: outcome.credential_id.clone(),
            outcome_ref: outcome_ref(outcome),
            state,
            source,
            reason: "provider_status".into(),
            evidence_digest: evidence.map(digest_of),
            resolved_by: people.0.map(str::to_string),
            approved_by: people.1.map(str::to_string),
        },
        outcome.ts + Duration::minutes(minutes),
        &evidence_key(),
    )
    .unwrap()
}

/// The resolutions of format 4's run, in the order an export writes them
/// (the order of their outcomes): record 3's result is confirmed delivered by
/// the provider; record 4's has two different confirmed answers, a provider's
/// and a two-person attestation, and nothing closes the conflict.
pub fn resolutions_v4(outcomes: &[OutcomeRecord]) -> Vec<ResolutionRecord> {
    use ResolutionSource::{OperatorAttested, ProviderStatus};
    use ResolutionState::{ConfirmedDelivered, ConfirmedNotDelivered};
    vec![
        resolution_of(
            &outcomes[1],
            (ConfirmedDelivered, ProviderStatus),
            Some("provider answer: delivered"),
            (None, None),
            10,
        ),
        resolution_of(
            &outcomes[2],
            (ConfirmedDelivered, ProviderStatus),
            Some("provider answer: delivered"),
            (None, None),
            10,
        ),
        resolution_of(
            &outcomes[2],
            (ConfirmedNotDelivered, OperatorAttested),
            Some("console screenshot"),
            (
                Some("oidc:https://idp#ops-kat-1"),
                Some("oidc:https://idp#ops-kat-2"),
            ),
            30,
        ),
    ]
}

/// A checkpoint of record `seq`, following `previous`.
pub fn checkpoint_at(
    records: &[AgentDecisionRecord],
    seq: usize,
    previous: Option<&Checkpoint>,
) -> Checkpoint {
    let record = &records[seq - 1];
    sign_checkpoint(
        Head {
            scope: SCOPE,
            seq: record.payload.seq,
            hash: &record.hash,
        },
        previous,
        record.payload.ts + Duration::seconds(5),
        synced(),
        &checkpoint_key(),
    )
    .unwrap()
}

/// Checkpoints of records 2 and 3; record 4 is newer than both.
pub fn checkpoints(records: &[AgentDecisionRecord]) -> Vec<Checkpoint> {
    let second = checkpoint_at(records, 2, None);
    let third = checkpoint_at(records, 3, Some(&second));
    vec![second, third]
}

/// The same run with records 3 and 4 rewritten (and re-signed, as someone
/// holding the evidence key could).
pub fn rewritten(records: &[AgentDecisionRecord]) -> Vec<AgentDecisionRecord> {
    let key = evidence_key();
    let mut out = records[..2].to_vec();
    let mut prev = records[1].hash.clone();
    for record in &records[2..] {
        let mut payload = record.payload.clone();
        payload.prev_hash.clone_from(&prev);
        payload.purpose = "rewritten".into();
        let record = seal(payload, &key).unwrap();
        prev.clone_from(&record.hash);
        out.push(record);
    }
    out
}

pub fn exported_at() -> DateTime<Utc> {
    t0() + Duration::hours(1)
}

pub fn exporter() -> Exporter {
    Exporter {
        tool: "kavach-evidence".into(),
        version: "kat".into(),
    }
}

/// A path in the system temporary directory that does not exist yet.
pub fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("kavach-{name}-{}", uuid::Uuid::new_v4().simple()))
}

/// Bundle format 2's run: the four decisions, then a payment that revoked
/// their mandate (record 5, ADR-012 §7).
pub fn revocation(records: &[AgentDecisionRecord]) -> RevocationRecord {
    // The legacy form: bundle-v2 stays byte-identical.
    revocation_with_digest(records, &"7d".repeat(32))
}

/// The same revocation stating its event by `digest`.
pub fn revocation_with_digest(records: &[AgentDecisionRecord], digest: &str) -> RevocationRecord {
    let head = records.last().unwrap();
    let revoked_at = head.payload.ts + Duration::seconds(30);
    let draft = RevocationDraft {
        tenant_id: TENANT.into(),
        partition_id: 0,
        source_system: "lms".into(),
        event_id: "pay-kat-1".into(),
        event_digest: digest.to_string(),
        event_type: "loan.paid".into(),
        record_pseudonym: "psn:3c4d5e6f708192a3".into(),
        occurred_at: revoked_at - Duration::seconds(20),
        revoked: vec!["ma-kat-root".into()],
        revoked_at,
    };
    let now = TrustedNow {
        utc: revoked_at,
        sync: SyncStatus::Synced { max_error_ms: 12 },
    };
    let payload = draft.complete(head.payload.seq + 1, &head.hash, evidence_key().0, now);
    seal_revocation(payload, &evidence_key()).unwrap()
}

/// The four decisions and the revocation, as one chain.
pub fn chain_v2() -> Vec<ChainRecord> {
    chain_with(revocation(&records()))
}

/// As [`chain_v2`], with the revocation stating its event by a tagged
/// digest (`sha256-jcs-v1:`), the form written now.
pub fn chain_v2_digest() -> Vec<ChainRecord> {
    let digest = format!("sha256-jcs-v1:{}", "7d".repeat(32));
    chain_with(revocation_with_digest(&records(), &digest))
}

fn chain_with(revocation: RevocationRecord) -> Vec<ChainRecord> {
    let records = records();
    records
        .into_iter()
        .map(ChainRecord::Decision)
        .chain([ChainRecord::Revocation(revocation)])
        .collect()
}

/// Checkpoints of records 2 and 3, and of the revocation (record 5).
pub fn checkpoints_v2(chain: &[ChainRecord]) -> Vec<Checkpoint> {
    use kavach_ports::agent_evidence::ChainEntry as _;
    let decisions: Vec<AgentDecisionRecord> = chain
        .iter()
        .filter_map(|r| r.as_decision().cloned())
        .collect();
    let mut all = checkpoints(&decisions);
    let last = chain.last().unwrap();
    let fifth = sign_checkpoint(
        Head {
            scope: SCOPE,
            seq: last.seq(),
            hash: last.hash(),
        },
        all.last(),
        last.ts() + Duration::seconds(5),
        synced(),
        &checkpoint_key(),
    )
    .unwrap();
    all.push(fifth);
    all
}

/// Bundle format 3's run: the format 2 run (its revocation stating its event
/// by a tagged digest), then the collections agent is quarantined (record 6)
/// and reinstated with a second principal's approval (record 7), ADR-013 §4.
pub fn chain_v3() -> Vec<ChainRecord> {
    use kavach_domain::{AgentState, ReasonCode};
    use kavach_ports::agent_evidence::ChainEntry as _;
    let mut chain = chain_v2_digest();
    let mut prev = chain.last().unwrap().hash().to_string();
    let mut seq = chain.last().unwrap().seq();
    let at = chain.last().unwrap().ts();
    let steps = [
        (
            AgentState::Active,
            AgentState::Quarantined,
            ReasonCode::RogueBehaviour,
            Some(format!("mac:{}", "5a".repeat(32))),
            None,
            at + Duration::seconds(60),
        ),
        (
            AgentState::Quarantined,
            AgentState::Active,
            ReasonCode::Reviewed,
            None,
            Some("ops-kat-2".to_string()),
            at + Duration::seconds(600),
        ),
    ];
    for (n, (from, to, reason, digest, approver, when)) in steps.into_iter().enumerate() {
        seq += 1;
        let draft = AgentStateDraft {
            tenant_id: TENANT.into(),
            partition_id: 0,
            agent_id: "collections-agent".into(),
            change_no: i64::try_from(n).unwrap() + 1,
            from_state: from,
            to_state: to,
            reason_code: reason,
            reason_digest: digest,
            changed_by: "ops-kat-1".into(),
            approved_by: approver,
            // Absent: bundle-v3 stays byte-identical.
            change_request_id: None,
            changed_at: when,
        };
        let now = TrustedNow {
            utc: when + Duration::seconds(1),
            sync: SyncStatus::Synced { max_error_ms: 12 },
        };
        let payload = draft.complete(seq, &prev, evidence_key().0, now);
        let record = seal_agent_state(payload, &evidence_key()).unwrap();
        prev.clone_from(&record.hash);
        chain.push(ChainRecord::AgentState(record));
    }
    chain
}

/// Bundle format 5 sample: a digest-only model authorization and its outcome.
pub fn chain_v5_model() -> Vec<ChainRecord> {
    let now = TrustedNow {
        utc: t0() + Duration::seconds(10),
        sync: SyncStatus::Synced { max_error_ms: 12 },
    };
    let invocation = seal_model_invocation(
        ModelInvocationDraft {
            tenant_id: TENANT.into(),
            partition_id: 0,
            actor: kavach_ports::agent_evidence::Actor {
                agent_id: "collections-agent".into(),
                identity_key: "oidc:https://idp.example/realms/kavach#collections-agent".into(),
            },
            mandate_chain: vec!["ma-kat-root".into()],
            mandate_id: "ma-kat-root".into(),
            action: "invoke_collections_model".into(),
            request_id: "model-kat-1".into(),
            subject_pseudonym: "psn:5b1f0a7c9d2e4f60".into(),
            model_role: ModelInvocationRole::Collections,
            model_digest: format!("sha256:{}", "a".repeat(64)),
            prompt_digest: "b".repeat(64),
            policy_versions: kavach_ports::agent_evidence::PolicyVersions {
                cedar: "sha256:cedar-kat".into(),
                cel: None,
                packs: vec![],
                tools: Some("sha256:tools-kat".into()),
                build: "kat".into(),
            },
            policy_decision: Decision::Pass,
            returned_decision: Decision::Pass,
            signals: vec!["authorized".into()],
        }
        .complete(1, GENESIS, evidence_key().0, now),
        &evidence_key(),
    )
    .unwrap();
    let outcome = seal_model_outcome(
        ModelOutcomeDraft {
            invocation: invocation.clone(),
            status: ModelOutcomeStatus::Completed,
            response_digest: Some("c".repeat(64)),
            duration_ms: 1_250,
        }
        .complete(2, &invocation.hash, evidence_key().0, now),
        &evidence_key(),
    )
    .unwrap();
    vec![
        ChainRecord::ModelInvocation(invocation),
        ChainRecord::ModelOutcome(outcome),
    ]
}

/// A linked, signed chain of decisions, one record per entry, from record 1.
pub fn decisions_of(decisions: &[Decision]) -> Vec<AgentDecisionRecord> {
    let key = evidence_key();
    let mut prev = GENESIS.to_string();
    decisions
        .iter()
        .zip(1..)
        .map(|(decision, seq)| {
            let record = seal(payload(seq, &prev, *decision), &key).unwrap();
            prev.clone_from(&record.hash);
            record
        })
        .collect()
}

/// A checkpoint of the chain's record `seq` (1-based), following `previous`.
pub fn checkpoint_of_chain(
    chain: &[ChainRecord],
    seq: usize,
    previous: Option<&Checkpoint>,
) -> Checkpoint {
    use kavach_ports::agent_evidence::ChainEntry as _;
    let record = &chain[seq - 1];
    sign_checkpoint(
        Head {
            scope: SCOPE,
            seq: record.seq(),
            hash: record.hash(),
        },
        previous,
        record.ts() + Duration::seconds(5),
        synced(),
        &checkpoint_key(),
    )
    .unwrap()
}

/// `review_action_hash` as Kavach writes it: `sha256-action-v1:` and 64
/// lowercase hex. A fixed value here; no verifier can recompute it, since
/// the action's parameters are never kept.
pub const REVIEW_ACTION_HASH: &str =
    "sha256-action-v1:4f1c2b9e7a6d5c3b0e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d";

/// A human review and its approval (`bundle-v5-review`): record 1 is the
/// call sent to human review, record 2 the approved call (allowed, with its
/// delivered outcome), both carrying the same `review_action_hash`, and
/// record 3 an ordinary allow without one.
pub fn review_records() -> Vec<AgentDecisionRecord> {
    review_records_with_proposal(false)
}

pub fn review_records_with_proposal(proposal: bool) -> Vec<AgentDecisionRecord> {
    let key = evidence_key();
    let mut prev = GENESIS.to_string();
    let steps = [
        (Decision::HumanReview, Decision::HumanReview),
        (Decision::HumanReview, Decision::Pass),
        (Decision::Pass, Decision::Pass),
    ];
    steps
        .into_iter()
        .zip(1..)
        .map(|((policy, returned), seq)| {
            let mut draft = payload(seq, &prev, returned);
            draft.action = "propose_plan".into();
            draft.params_mac = Some("mac:9a8b7c6d5e4f3021".into());
            draft.policy_decision = policy;
            if proposal && seq == 2 {
                draft.credential_id = None;
                draft.credential_expires_at = None;
            } else if proposal && seq == 3 {
                draft.action = "send_reminder".into();
            }
            if policy == Decision::HumanReview {
                draft.request_id = "kat-review-1".into();
                draft.review_action_hash = Some(REVIEW_ACTION_HASH.into());
                draft.signals = vec!["escalated".into(), "waiver-ceiling".into()];
            }
            let record = seal(draft, &key).unwrap();
            prev.clone_from(&record.hash);
            record
        })
        .collect()
}

/// The approved call (record 2) and record 3 were both delivered.
pub fn review_outcomes(records: &[AgentDecisionRecord]) -> Vec<OutcomeRecord> {
    let key = evidence_key();
    records[1..]
        .iter()
        .filter(|record| record.payload.credential_id.is_some())
        .map(|record| {
            sign_outcome(
                TENANT,
                record.payload.credential_id.as_deref().unwrap(),
                &record.hash,
                Outcome::Delivered,
                "provider_202",
                record.payload.ts + Duration::seconds(2),
                &key,
            )
            .unwrap()
        })
        .collect()
}
