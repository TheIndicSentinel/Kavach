//! Agent Decision Record v1 and its chain (ADR-005 §4, H5a-3b).
//!
//! Records chain per `(tenant, partition)` in their own table, not linked to
//! the v1 `decision_events` chain (that merge is M2). Each record is hashed
//! (`v2`: SHA-256 over `kavach-evidence-v2` ‖ `prev_hash` ‖ RFC 8785 JCS of
//! the payload) and signed individually with a dedicated evidence key over a
//! domain-separated message. The subject is a keyed pseudonym, never the raw
//! reference (an ADR-005 §7 deviation until per-subject crypto-shredding).

use std::collections::BTreeMap;
use std::future::Future;

use chrono::{DateTime, NaiveDate, Utc};
use kavach_domain::Decision;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chain_record::{
    AgentStateDraft, AgentStateRecord, ChainRecord, ModelInvocationDraft, ModelOutcomeDraft,
    ModelOutcomeRecord, RevocationDraft, RevocationRecord,
};
use crate::error::PortError;
use crate::keys::{verify_ed25519, PublicKey};
use crate::time::{SyncStatus, TimeSource};

pub const KIND_AGENT_DECISION: &str = "agent_decision";
/// A revocation by a system-of-record event (ADR-012 §7).
pub const KIND_MANDATE_REVOCATION: &str = "mandate_revocation";
pub const KIND_AGENT_STATE: &str = "agent_state";
pub const HASH_ALG_V2: &str = "v2";
pub const HASH_PREFIX: &[u8] = b"kavach-evidence-v2";
pub const SIG_PREFIX: &[u8] = b"kavach-agent-evidence-sig-v1:";
pub const OUTCOME_SIG_PREFIX: &[u8] = b"kavach-agent-outcome-sig-v1:";
/// v2 adds the reason code (H5b); v1 rows (no reason) still verify.
pub const OUTCOME_SIG_PREFIX_V2: &[u8] = b"kavach-agent-outcome-sig-v2:";
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Selects one bounded recovery stream and the registry used to identify proposals.
#[derive(Clone, Copy, Default)]
pub struct StuckAllowFilter<'a> {
    pub proposal_actions: &'a [String],
    pub registry_digest: Option<&'a str>,
    pub missing_credential: bool,
}

/// Who acted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub agent_id: String,
    /// Source-qualified identity (e.g. `oidc:<iss>#<sub>`).
    pub identity_key: String,
}

/// Exact rules that produced the decision (ADR-005 §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVersions {
    /// Digest of the compiled-in Cedar schema and policies.
    pub cedar: String,
    pub cel: Option<String>,
    pub packs: Vec<String>,
    /// Digest of the agent tool registry (which parameters are
    /// reference-only, which values are allowed). Absent in records written
    /// before H5b, so their canonical bytes are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<String>,
    /// Build identity of the deciding binary.
    pub build: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeSync {
    pub status: String,
    pub max_error_ms: Option<u64>,
}

/// `time_sync.status` of evidence written under a development clock.
pub const DEV_FIXED: &str = "dev_fixed";

impl TimeSync {
    /// Written under a development clock (`kavach dev up --at` / `--clock`).
    #[must_use]
    pub fn is_dev_fixed(&self) -> bool {
        self.status == DEV_FIXED
    }
}

impl From<SyncStatus> for TimeSync {
    fn from(sync: SyncStatus) -> Self {
        match sync {
            SyncStatus::Synced { max_error_ms } => Self {
                status: "synced".into(),
                max_error_ms: Some(max_error_ms),
            },
            SyncStatus::Unsynced => Self {
                status: "unsynced".into(),
                max_error_ms: None,
            },
            SyncStatus::Unknown => Self {
                status: "unknown".into(),
                max_error_ms: None,
            },
            SyncStatus::DevFixed => Self {
                status: DEV_FIXED.into(),
                max_error_ms: None,
            },
        }
    }
}

/// The hashed and signed content of a record (everything but `hash`/`sig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDecisionPayload {
    pub record_id: String,
    pub tenant_id: String,
    pub partition_id: i32,
    pub seq: i64,
    pub prev_hash: String,
    pub kind: String,
    pub hash_alg: String,
    /// The evidence key; inside the payload so a signature cannot be paired
    /// with another key id.
    pub key_id: String,
    pub actor: Actor,
    /// Mandate ids from root to the acting mandate.
    pub chain: Vec<String>,
    pub mandate_id: String,
    pub purpose: String,
    pub consent_refs: Vec<String>,
    pub action: String,
    pub request_id: String,
    pub subject_pseudonym: String,
    /// Keyed MAC of the canonical parameters; `None` when parameters were
    /// refused as raw identifiers (only the violation is recorded).
    pub params_mac: Option<String>,
    /// Exact-action binding used to begin D17 approval for a HUMAN_REVIEW.
    /// It is a digest only; source parameters remain transient and are never
    /// included in evidence. Omitted from older records for hash compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_action_hash: Option<String>,
    pub policy_versions: PolicyVersions,
    pub signals: Vec<String>,
    /// The authorization outcome before the commit-time checks.
    pub pre_commit_decision: Decision,
    pub policy_decision: Decision,
    pub returned_decision: Decision,
    pub obligations: Vec<String>,
    /// The credential minted with this id (`jti`); only on an allow.
    pub credential_id: Option<String>,
    pub credential_expires_at: Option<DateTime<Utc>>,
    pub send_by: Option<DateTime<Utc>>,
    pub time_sync: TimeSync,
    pub ts: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDecisionRecord {
    #[serde(flatten)]
    pub payload: AgentDecisionPayload,
    pub hash: String,
    pub sig: String,
}

impl AgentDecisionRecord {
    /// Allowed records authorize a forward (PASS or ALERT, ADR-001).
    #[must_use]
    pub fn is_allow(&self) -> bool {
        is_allow(self.payload.returned_decision)
    }
}

#[must_use]
pub fn is_allow(decision: Decision) -> bool {
    matches!(decision, Decision::Pass | Decision::Alert)
}

/// `v2` hash of a payload, as lowercase hex.
pub fn payload_hash(payload: &AgentDecisionPayload) -> Result<String, PortError> {
    content_hash(&payload.prev_hash, payload)
}

/// `v2` hash of any record's payload: SHA-256 over `kavach-evidence-v2` ‖
/// `prev_hash` ‖ RFC 8785 JCS of the payload. The payload holds its `kind`,
/// so a record of one kind never hashes like a record of another.
pub fn content_hash<T: Serialize>(prev_hash: &str, payload: &T) -> Result<String, PortError> {
    let canonical = crate::jcs::to_vec(payload)?;
    let mut hasher = Sha256::new();
    hasher.update(HASH_PREFIX);
    hasher.update(prev_hash.as_bytes());
    hasher.update(&canonical);
    Ok(format!("{:x}", hasher.finalize()))
}

/// What every record of an agent chain has, whatever its kind: its place
/// (`seq`, `prev_hash`), its key and time, and its hash and signature.
pub trait ChainEntry {
    /// The kind its signed payload states.
    fn kind(&self) -> &str;
    /// The hash algorithm its payload states (`v2`).
    fn hash_alg(&self) -> &str;
    /// Rules on the shape of the payload that a hash and a signature do not
    /// establish (a record whose signer wrote an unreadable form is not
    /// evidence of anything). `Err` names the rule.
    fn form(&self) -> Result<(), &'static str> {
        Ok(())
    }
    /// The kind a record of this type must state.
    fn expected_kind(&self) -> &'static str;
    fn tenant_id(&self) -> &str;
    fn partition_id(&self) -> i32;
    fn seq(&self) -> i64;
    /// When it was written (a decision's `ts`, a revocation's
    /// `recorded_at`).
    fn ts(&self) -> DateTime<Utc>;
    fn prev_hash(&self) -> &str;
    fn key_id(&self) -> &str;
    fn time_sync(&self) -> &TimeSync;
    fn hash(&self) -> &str;
    fn sig(&self) -> &str;
    /// The `v2` hash of its content; `None` if it cannot be serialised.
    fn content_hash(&self) -> Option<String>;
    /// The decision, when the record is one.
    fn as_decision(&self) -> Option<&AgentDecisionRecord>;
}

impl ChainEntry for AgentDecisionRecord {
    fn kind(&self) -> &str {
        &self.payload.kind
    }
    fn hash_alg(&self) -> &str {
        &self.payload.hash_alg
    }
    fn expected_kind(&self) -> &'static str {
        KIND_AGENT_DECISION
    }
    fn tenant_id(&self) -> &str {
        &self.payload.tenant_id
    }
    fn partition_id(&self) -> i32 {
        self.payload.partition_id
    }
    fn seq(&self) -> i64 {
        self.payload.seq
    }
    fn ts(&self) -> DateTime<Utc> {
        self.payload.ts
    }
    fn prev_hash(&self) -> &str {
        &self.payload.prev_hash
    }
    fn key_id(&self) -> &str {
        &self.payload.key_id
    }
    fn time_sync(&self) -> &TimeSync {
        &self.payload.time_sync
    }
    fn hash(&self) -> &str {
        &self.hash
    }
    fn sig(&self) -> &str {
        &self.sig
    }
    fn content_hash(&self) -> Option<String> {
        payload_hash(&self.payload).ok()
    }
    fn as_decision(&self) -> Option<&AgentDecisionRecord> {
        Some(self)
    }
}

#[must_use]
pub fn signing_message(hash: &str) -> Vec<u8> {
    let mut message = SIG_PREFIX.to_vec();
    message.extend_from_slice(hash.as_bytes());
    message
}

/// Signs with the evidence key, synchronously (the key is held in memory;
/// signing happens under the partition lock). Signs nothing but evidence.
pub trait EvidenceSigner: Send + Sync {
    fn key_id(&self) -> &str;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PortError>;
}

/// Hashes and signs a payload into a record.
pub fn seal(
    payload: AgentDecisionPayload,
    signer: &dyn EvidenceSigner,
) -> Result<AgentDecisionRecord, PortError> {
    if payload.key_id != signer.key_id() {
        return Err(PortError::invalid("payload key_id differs from the signer"));
    }
    let hash = payload_hash(&payload)?;
    let sig = hex::encode(signer.sign(&signing_message(&hash))?);
    Ok(AgentDecisionRecord { payload, hash, sig })
}

/// What a commit binds a `request_id` to: a retry must carry the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestBinding {
    pub action: String,
    pub params_mac: Option<String>,
    pub subject_pseudonym: String,
    pub mandate_id: String,
    /// D17 metadata present only for execution-idempotent commits. Defaults
    /// preserve deserialization of pre-D17 stored bindings.
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub execution_id: Option<String>,
}

/// A contact-slot reservation, made only when the decision allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactReservation {
    pub ist_date: NaiveDate,
    pub max_per_day: u32,
}

/// Everything a commit needs; the store fills seq, links, hashes and signs.
#[derive(Debug, Clone)]
pub struct CommitRequest {
    pub tenant_id: String,
    pub partition_id: i32,
    /// Storage idempotency identity. Normally the request ID; approved
    /// execution retries use the server-issued execution ID while the signed
    /// payload retains the original request ID.
    pub idempotency_key: String,
    pub binding: RequestBinding,
    /// Draft payload: `seq`, `prev_hash`, `record_id`, final decisions,
    /// credential fields, `time_sync` and `ts` are set by the store.
    pub draft: AgentDecisionPayload,
    /// Present for contact actions: reserve a slot on allow.
    pub contact: Option<ContactReservation>,
    /// Pre-allocated `jti`, kept only if the final decision allows. `None`
    /// for an action that sends nothing (a proposal, P1.15): its allow is
    /// recorded with no credential. The caller decides this from the server's
    /// own tool registry, never from the request.
    pub credential_id: Option<String>,
    pub credential_ttl: chrono::Duration,
    /// Maximum clock error accepted at commit.
    pub max_clock_error_ms: u64,
}

impl CommitRequest {
    /// Keeps the database idempotency key and signed action identity aligned.
    pub fn validate_idempotency(&self) -> Result<(), PortError> {
        let valid_key = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
                })
        };
        let valid_approval_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        if !valid_key(&self.idempotency_key) {
            return Err(PortError::invalid("idempotency key is malformed"));
        }
        match (
            self.binding.request_id.as_deref(),
            self.binding.approval_id.as_deref(),
            self.binding.execution_id.as_deref(),
        ) {
            (None, None, None) if self.idempotency_key == self.draft.request_id => Ok(()),
            (Some(request_id), Some(approval_id), Some(execution_id))
                if valid_key(request_id)
                    && valid_approval_id(approval_id)
                    && valid_approval_id(execution_id)
                    && request_id == self.draft.request_id
                    && execution_id == self.idempotency_key =>
            {
                Ok(())
            }
            _ => Err(PortError::invalid(
                "execution idempotency metadata must bind the approval and original request",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitResult {
    Committed(Box<AgentDecisionRecord>),
    /// The same request was already committed; its record is returned and
    /// nothing new is reserved or written.
    Replayed(Box<AgentDecisionRecord>),
    /// The `request_id` was used for different content.
    Conflict(Box<AgentDecisionRecord>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The provider accepted it.
    Delivered,
    /// Nothing was sent: the connection failed before any request went out.
    Failed,
    /// The provider refused it (provably not delivered).
    Refused,
    /// The allow was committed but nothing was sent (resolver or broker
    /// failure, `send_by` passed before forwarding).
    NotExecuted,
    /// Sent, result not known (timeout or loss after sending, 408, 5xx, a
    /// `jti` conflict). Never retried.
    Unknown,
}

impl Outcome {
    pub const ALL: [Self; 5] = [
        Self::Delivered,
        Self::Failed,
        Self::Refused,
        Self::NotExecuted,
        Self::Unknown,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::NotExecuted => "not_executed",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == value)
    }

    /// Final: the provider settled it. `Unknown` is not final (the send may
    /// or may not have happened; reconciliation decides), but a retry gets
    /// it all the same, replayed, and nothing is sent again.
    #[must_use]
    pub fn is_final(self) -> bool {
        self != Self::Unknown
    }
}

/// An outcome reason: `[a-z0-9_]{1,64}`, a code, never a value.
#[must_use]
pub fn is_reason_code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// What happened after an allow, linked by `credential_id` (off-chain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRecord {
    pub tenant_id: String,
    pub credential_id: String,
    pub record_hash: String,
    pub outcome: Outcome,
    /// Why (a code such as `provider_409` or `timeout_after_send`). Signed
    /// (v2). `None` only on v1 rows written before H5b.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub ts: DateTime<Utc>,
    pub key_id: String,
    pub sig: String,
}

/// The signed message: v2 (with the reason) when there is a reason, v1
/// otherwise (rows written before H5b).
#[must_use]
pub fn outcome_message(
    credential_id: &str,
    record_hash: &str,
    outcome: Outcome,
    reason: Option<&str>,
    ts: DateTime<Utc>,
) -> Vec<u8> {
    let ts = ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let outcome = outcome.as_str();
    let (mut message, body) = match reason {
        None => (
            OUTCOME_SIG_PREFIX.to_vec(),
            format!("{credential_id}\n{record_hash}\n{outcome}\n{ts}"),
        ),
        Some(reason) => (
            OUTCOME_SIG_PREFIX_V2.to_vec(),
            format!("{credential_id}\n{record_hash}\n{outcome}\n{reason}\n{ts}"),
        ),
    };
    message.extend_from_slice(body.as_bytes());
    message
}

/// Signs an outcome (always v2, with a reason code).
pub fn sign_outcome(
    tenant_id: &str,
    credential_id: &str,
    record_hash: &str,
    outcome: Outcome,
    reason: &str,
    ts: DateTime<Utc>,
    signer: &dyn EvidenceSigner,
) -> Result<OutcomeRecord, PortError> {
    if !is_reason_code(reason) {
        return Err(PortError::invalid(
            "outcome reason must be a code: [a-z0-9_]{1,64}",
        ));
    }
    let sig = hex::encode(signer.sign(&outcome_message(
        credential_id,
        record_hash,
        outcome,
        Some(reason),
        ts,
    ))?);
    Ok(OutcomeRecord {
        tenant_id: tenant_id.into(),
        credential_id: credential_id.into(),
        record_hash: record_hash.into(),
        outcome,
        reason: Some(reason.into()),
        ts,
        key_id: signer.key_id().into(),
        sig,
    })
}

/// An `unknown` outcome the reconciler may still resolve (ADR-017 R2), with
/// the action of the decision it belongs to (which says which provider to
/// ask). Nothing here is a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedOutcome {
    pub outcome: OutcomeRecord,
    pub action: String,
}

/// An unknown outcome and its complete ADR-017 history for operator review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownOutcomeReview {
    pub outcome: OutcomeRecord,
    pub action: String,
    pub resolutions: Vec<crate::outcome_resolution::ResolutionRecord>,
}

/// Result of appending a model invocation. `created` is true only for the
/// caller that atomically committed the first record; only that caller may
/// forward the request to the model provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelInvocationAppend {
    pub record: crate::chain_record::ModelInvocationRecord,
    pub created: bool,
}

/// Agent evidence persistence (ADR-005 §6 phase 1).
///
/// `commit` is one transaction: lock the partition head, then (allow only,
/// lock order head → counter) re-check trusted time against `send_by` and
/// reserve a contact slot; build, hash and sign the record; append; advance
/// the head. Any failure rolls everything back, so no allow exists without
/// its record and no slot is reserved without one.
pub trait AgentEvidenceStore: Send + Sync {
    fn commit(
        &self,
        request: CommitRequest,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<CommitResult, PortError>> + Send;

    /// The record for a request, if committed.
    fn get_by_request(
        &self,
        tenant_id: &str,
        agent_id: &str,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<AgentDecisionRecord>, PortError>> + Send;

    /// Records the outcome for an allowed record's credential, once.
    fn record_outcome(
        &self,
        outcome: OutcomeRecord,
    ) -> impl Future<Output = Result<(), PortError>> + Send;

    fn outcome(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> impl Future<Output = Result<Option<OutcomeRecord>, PortError>> + Send;

    /// Keeps a resolution of an `unknown` outcome (ADR-017), append-only.
    /// `true` when this call wrote it; `false` when the same `(source,
    /// state)` was already kept for that outcome (a repeat changes nothing).
    /// `Invalid` for a form that breaks the rules (who may say what);
    /// `Rejected` unless the credential's outcome exists, is `unknown` and is
    /// the one the resolution refers to.
    fn record_resolution(
        &self,
        resolution: crate::outcome_resolution::ResolutionRecord,
    ) -> impl Future<Output = Result<bool, PortError>> + Send;

    /// Every resolution of a credential's outcome, oldest first (then by
    /// source and state): the input of
    /// [`crate::outcome_resolution::governing`].
    fn resolutions(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> impl Future<Output = Result<Vec<crate::outcome_resolution::ResolutionRecord>, PortError>> + Send;

    /// The `unknown` outcomes of a tenant the reconciler may still resolve:
    /// no confirmed resolution and no `ambiguous` from the reconciler
    /// ([`crate::outcome_resolution::needs_reconciling`]), oldest outcome
    /// first, at most `limit`.
    fn unresolved_outcomes(
        &self,
        tenant_id: &str,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<UnresolvedOutcome>, PortError>> + Send;

    /// All unknown outcomes for operator review, regardless of whether their
    /// history is unresolved, ambiguous, conflicted, or confirmed. Ordered by
    /// credential id; `after` is the last credential id on the prior page.
    fn unknown_outcome_reviews(
        &self,
        tenant_id: &str,
        after: Option<&str>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<UnknownOutcomeReview>, PortError>> + Send;

    /// Allowed decisions of the tenant with **no outcome row**, decided after
    /// `decided_after` and before `decided_before` (by the record's own
    /// time), oldest first, at most `limit`. An allow whose outcome could not
    /// be written is found here once it is old enough that no live call can
    /// still be about to write it (ADR-017, F7).
    ///
    /// Excludes proposal actions evidenced under the supplied registry digest.
    /// Missing credentials are queried separately from recoverable sends.
    fn stuck_allows(
        &self,
        tenant_id: &str,
        filter: StuckAllowFilter<'_>,
        decided_after: DateTime<Utc>,
        decided_before: DateTime<Utc>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<AgentDecisionRecord>, PortError>> + Send;

    /// What the tenant's unknown outcomes look like by governing state, for
    /// signals (ADR-017 R3a). Read-only.
    fn resolution_summary(
        &self,
        tenant_id: &str,
    ) -> impl Future<Output = Result<crate::outcome_resolution::ResolutionSummary, PortError>> + Send;

    /// All records of a partition, of every kind, in `seq` order (export /
    /// verification).
    fn records(
        &self,
        tenant_id: &str,
        partition_id: i32,
    ) -> impl Future<Output = Result<Vec<ChainRecord>, PortError>> + Send;

    /// Appends a signed model invocation record to the same partition chain.
    /// Repeating the exact `(tenant, agent, request_id)` and content returns
    /// the existing record with `created = false`; only the first append has
    /// `created = true`, and reusing that identity for other content is rejected.
    fn append_model_invocation(
        &self,
        draft: ModelInvocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<ModelInvocationAppend, PortError>> + Send;

    /// Appends the signed result for an existing invocation to the same
    /// partition chain. Exact replays return the stored record; changed
    /// outcomes for that invocation are rejected.
    fn append_model_outcome(
        &self,
        draft: ModelOutcomeDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<ModelOutcomeRecord, PortError>> + Send;

    /// Appends the record of a revocation by a system-of-record event
    /// (ADR-012 §7), at most once per event: appending the same revocation
    /// again returns the stored record, and a different one for the same
    /// event is `Rejected`. Its time is trusted time now (`recorded_at`).
    fn append_revocation(
        &self,
        draft: RevocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<RevocationRecord, PortError>> + Send;

    /// The record of a revocation event, if one was written.
    fn revocation_record(
        &self,
        tenant_id: &str,
        source_system: &str,
        event_id: &str,
    ) -> impl Future<Output = Result<Option<RevocationRecord>, PortError>> + Send;

    /// Appends the record of a change of an agent's state (ADR-013 §4), at
    /// most once per `(tenant, agent, change_no)`: appending the same change
    /// again returns the stored record, and a different one for the same
    /// change is `Rejected`.
    fn append_agent_state(
        &self,
        draft: AgentStateDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<AgentStateRecord, PortError>> + Send;

    /// The record of change `change_no` of an agent's state, if one was
    /// written.
    fn agent_state_record(
        &self,
        tenant_id: &str,
        agent_id: &str,
        change_no: i64,
    ) -> impl Future<Output = Result<Option<AgentStateRecord>, PortError>> + Send;

    /// The committed decision with `record_id`, if any (operator reads).
    fn record(
        &self,
        tenant_id: &str,
        record_id: &str,
    ) -> impl Future<Output = Result<Option<AgentDecisionRecord>, PortError>> + Send;

    /// Contacts reserved for a subject on an IST date.
    fn contacts_on(
        &self,
        tenant_id: &str,
        subject_pseudonym: &str,
        ist_date: NaiveDate,
    ) -> impl Future<Output = Result<u32, PortError>> + Send;
}

/// Shared commit-time decision (used by every store, so they agree): the
/// final decision and the reason it changed, given the pre-commit decision,
/// trusted time at commit and whether a slot could be reserved.
#[must_use]
pub fn finalise(
    pre_commit: Decision,
    request: &CommitRequest,
    now: crate::time::TrustedNow,
) -> (Decision, Option<&'static str>) {
    if !is_allow(pre_commit) || request.contact.is_none() {
        return (pre_commit, None);
    }
    if now.require_synced(request.max_clock_error_ms).is_err() {
        return (Decision::Block, Some("trusted_time_unavailable"));
    }
    if request.draft.send_by.is_some_and(|by| now.utc >= by) {
        return (Decision::Block, Some("window_closed"));
    }
    (pre_commit, None)
}

/// Fills the store-owned fields of a draft.
#[must_use]
pub fn complete_payload(
    request: &CommitRequest,
    seq: i64,
    prev_hash: &str,
    final_decision: Decision,
    reason: Option<&str>,
    now: crate::time::TrustedNow,
) -> AgentDecisionPayload {
    let mut payload = request.draft.clone();
    payload.record_id = uuid_like(&request.tenant_id, request.partition_id, seq);
    payload.seq = seq;
    payload.prev_hash = prev_hash.to_string();
    payload.kind = KIND_AGENT_DECISION.into();
    payload.hash_alg = HASH_ALG_V2.into();
    // A released D17 action remains a policy HUMAN_REVIEW. The approval
    // changes the returned authorization result, not what policy decided.
    if request.binding.approval_id.is_none() {
        payload.policy_decision = final_decision;
    }
    payload.returned_decision = final_decision;
    if let Some(reason) = reason {
        payload.signals.push(reason.to_string());
    }
    if let (true, Some(credential_id)) = (is_allow(final_decision), &request.credential_id) {
        payload.credential_id = Some(credential_id.clone());
        payload.credential_expires_at = Some(now.utc + request.credential_ttl);
        if let (Some(exp), Some(by)) = (payload.credential_expires_at, payload.send_by) {
            payload.credential_expires_at = Some(exp.min(by));
        }
    } else {
        // A converted allow never carries a credential that was not issued,
        // and an allow of an action that sends nothing has none (P1.15).
        payload.credential_id = None;
        payload.credential_expires_at = None;
    }
    if payload.policy_decision != Decision::HumanReview {
        payload.review_action_hash = None;
    }
    payload.time_sync = now.sync.into();
    payload.ts = now.utc;
    payload
}

fn uuid_like(tenant: &str, partition: i32, seq: i64) -> String {
    format!("adr:{tenant}:{partition}:{seq}")
}

/// Problems found by [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error(
        "record {seq}: signed with development key {key_id}; dev-signed evidence is not \
         accepted (use verify_dev_chain for development stacks)"
    )]
    DevKey { seq: i64, key_id: String },
    #[error(
        "record {seq}: written under a development clock (time_sync dev_fixed); development \
         evidence is not accepted (use verify_dev_chain for development stacks)"
    )]
    DevClock { seq: i64 },
    #[error("record {seq}: kind {kind} is not the kind of this record")]
    Kind { seq: i64, kind: String },
    #[error("record {seq}: malformed record: {reason}")]
    Form { seq: i64, reason: &'static str },
    #[error("record {seq}: hash_alg {hash_alg} is not one this verifier knows")]
    HashAlg { seq: i64, hash_alg: String },
    #[error("record {seq}: expected seq {expected}")]
    Gap { seq: i64, expected: i64 },
    #[error("record {seq}: prev_hash does not link to the previous record")]
    Link { seq: i64 },
    #[error("record {seq}: hash does not match its payload")]
    Hash { seq: i64 },
    #[error("record {seq}: signature invalid ({reason})")]
    Signature { seq: i64, reason: String },
    #[error(
        "chain head is seq {actual_seq} / {actual_hash}, expected {expected_seq} / {expected_hash}"
    )]
    Head {
        actual_seq: i64,
        actual_hash: String,
        expected_seq: i64,
        expected_hash: String,
    },
    #[error("the outcome of {credential_id} does not verify")]
    Outcome { credential_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub records: usize,
    pub head_seq: i64,
    pub head_hash: String,
    /// Allows whose credential lifetime has passed with no recorded
    /// outcome (e.g. a crash between commit and forward), by credential id.
    pub outcome_missing: Vec<String>,
    /// Outcomes recorded as `unknown` (sent, result not known).
    pub outcome_unknown: Vec<String>,
}

/// Verifies a partition offline: `seq` continuity from 1, links, hashes and
/// signatures against `keys`, and (when the operator recorded it out of
/// band) the expected head — without which a truncated tail is undetectable.
/// `outcomes` are checked for signatures (v1 or v2): one that does not
/// verify is an error, as it is for `verify-bundle`. Allows past their
/// credential expiry at `now` without an outcome are reported as missing,
/// recorded `unknown` outcomes as unknown.
/// Key ids with this prefix are development keys (`kavach-devkit`):
/// refused at production startup and by [`verify_chain`].
pub const DEV_KEY_PREFIX: &str = "dev-";

#[must_use]
pub fn is_dev_key(key_id: &str) -> bool {
    key_id.starts_with(DEV_KEY_PREFIX)
}

pub fn verify_chain<R: ChainEntry>(
    records: &[R],
    keys: &BTreeMap<String, PublicKey>,
    expected_head: Option<(i64, &str)>,
    outcomes: &[OutcomeRecord],
    now: DateTime<Utc>,
) -> Result<ChainReport, ChainError> {
    verify(records, keys, expected_head, outcomes, now, false)
}

/// [`verify_chain`] for development stacks: also accepts evidence signed
/// with `dev-` keys. Never use it to accept evidence from a deployment.
pub fn verify_dev_chain<R: ChainEntry>(
    records: &[R],
    keys: &BTreeMap<String, PublicKey>,
    expected_head: Option<(i64, &str)>,
    outcomes: &[OutcomeRecord],
    now: DateTime<Utc>,
) -> Result<ChainReport, ChainError> {
    verify(records, keys, expected_head, outcomes, now, true)
}

/// Whether evidence signed with `dev-` keys is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevKeys {
    /// Evidence from a deployment: `dev-` keys are an error.
    Refuse,
    /// A development stack only.
    Accept,
}

/// The record a segment follows: its `seq` and hash, taken from a verified
/// checkpoint. [`SegmentStart::GENESIS`] is the start of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentStart<'a> {
    pub seq: i64,
    pub hash: &'a str,
}

impl SegmentStart<'static> {
    pub const GENESIS: Self = Self {
        seq: 0,
        hash: GENESIS,
    };
}

/// [`verify_chain`] for a segment that starts after a checkpoint rather
/// than at the first record (ADR-005 §10). The caller must have verified
/// the checkpoint that supplies `start`; nothing before it is checked.
pub fn verify_segment<R: ChainEntry>(
    records: &[R],
    start: SegmentStart<'_>,
    keys: &BTreeMap<String, PublicKey>,
    expected_head: Option<(i64, &str)>,
    outcomes: &[OutcomeRecord],
    now: DateTime<Utc>,
    dev_keys: DevKeys,
) -> Result<ChainReport, ChainError> {
    verify_from(
        records,
        start,
        keys,
        expected_head,
        outcomes,
        now,
        dev_keys == DevKeys::Accept,
    )
}

/// One record of a chain: not dev-signed (unless allowed), the expected
/// `seq`, linked to `prev`, hashing to its content and signed by a key in
/// `keys`.
pub fn check_record<R: ChainEntry + ?Sized>(
    record: &R,
    expected_seq: i64,
    prev: &str,
    keys: &BTreeMap<String, PublicKey>,
    allow_dev_keys: bool,
) -> Result<(), ChainError> {
    let seq = record.seq();
    if record.kind() != record.expected_kind() {
        return Err(ChainError::Kind {
            seq,
            kind: record.kind().to_string(),
        });
    }
    if let Err(reason) = record.form() {
        return Err(ChainError::Form { seq, reason });
    }
    if record.hash_alg() != HASH_ALG_V2 {
        return Err(ChainError::HashAlg {
            seq,
            hash_alg: record.hash_alg().to_string(),
        });
    }
    if !allow_dev_keys && is_dev_key(record.key_id()) {
        return Err(ChainError::DevKey {
            seq,
            key_id: record.key_id().to_string(),
        });
    }
    if !allow_dev_keys && record.time_sync().is_dev_fixed() {
        return Err(ChainError::DevClock { seq });
    }
    if seq != expected_seq {
        return Err(ChainError::Gap {
            seq,
            expected: expected_seq,
        });
    }
    if record.prev_hash() != prev {
        return Err(ChainError::Link { seq });
    }
    if record.content_hash().as_deref() != Some(record.hash()) {
        return Err(ChainError::Hash { seq });
    }
    let signature = |reason: String| ChainError::Signature { seq, reason };
    let key = keys
        .get(record.key_id())
        .ok_or_else(|| signature(format!("unknown key {}", record.key_id())))?;
    let sig = hex::decode(record.sig()).map_err(|_| signature("not hex".into()))?;
    verify_ed25519(key, &signing_message(record.hash()), &sig).map_err(|e| signature(e.to_string()))
}

/// One record on its own: its hash matches its content and its signature
/// verifies with a key in `keys` (`dev-` keys only if allowed). This says
/// **nothing about the chain**: not that the record is in it, nor that no
/// record before or after it is missing. Verify a bundle for that.
pub fn check_record_signature<R: ChainEntry + ?Sized>(
    record: &R,
    keys: &BTreeMap<String, PublicKey>,
    allow_dev_keys: bool,
) -> Result<(), ChainError> {
    check_record(
        record,
        record.seq(),
        record.prev_hash(),
        keys,
        allow_dev_keys,
    )
}

/// Whether an outcome's signature (v1 or v2) verifies with a key in `keys`
/// and its reason, if any, is a reason code.
#[must_use]
pub fn outcome_verifies(outcome: &OutcomeRecord, keys: &BTreeMap<String, PublicKey>) -> bool {
    let key = keys.get(&outcome.key_id);
    let sig = hex::decode(&outcome.sig).unwrap_or_default();
    let reason_ok = outcome.reason.as_deref().is_none_or(is_reason_code);
    let message = outcome_message(
        &outcome.credential_id,
        &outcome.record_hash,
        outcome.outcome,
        outcome.reason.as_deref(),
        outcome.ts,
    );
    reason_ok && key.is_some_and(|k| verify_ed25519(k, &message, &sig).is_ok())
}

fn verify<R: ChainEntry>(
    records: &[R],
    keys: &BTreeMap<String, PublicKey>,
    expected_head: Option<(i64, &str)>,
    outcomes: &[OutcomeRecord],
    now: DateTime<Utc>,
    allow_dev_keys: bool,
) -> Result<ChainReport, ChainError> {
    verify_from(
        records,
        SegmentStart::GENESIS,
        keys,
        expected_head,
        outcomes,
        now,
        allow_dev_keys,
    )
}

fn verify_from<R: ChainEntry>(
    records: &[R],
    start: SegmentStart<'_>,
    keys: &BTreeMap<String, PublicKey>,
    expected_head: Option<(i64, &str)>,
    outcomes: &[OutcomeRecord],
    now: DateTime<Utc>,
    allow_dev_keys: bool,
) -> Result<ChainReport, ChainError> {
    let mut prev = start.hash.to_string();
    for (index, record) in records.iter().enumerate() {
        let expected = start
            .seq
            .saturating_add(i64::try_from(index).unwrap_or(i64::MAX))
            .saturating_add(1);
        check_record(record, expected, &prev, keys, allow_dev_keys)?;
        prev = record.hash().to_string();
    }
    let head_seq = records.last().map_or(start.seq, ChainEntry::seq);
    if let Some((expected_seq, expected_hash)) = expected_head {
        if head_seq != expected_seq || prev != expected_hash {
            return Err(ChainError::Head {
                actual_seq: head_seq,
                actual_hash: prev,
                expected_seq,
                expected_hash: expected_hash.into(),
            });
        }
    }
    let mut known = std::collections::BTreeSet::new();
    let mut outcome_unknown = Vec::new();
    for outcome in outcomes {
        if outcome_verifies(outcome, keys) {
            known.insert(outcome.credential_id.clone());
            if outcome.outcome == Outcome::Unknown {
                outcome_unknown.push(outcome.credential_id.clone());
            }
        } else {
            // A row that does not verify is evidence of tampering, not a
            // gap: fail, as the bundle verifier does.
            return Err(ChainError::Outcome {
                credential_id: outcome.credential_id.clone(),
            });
        }
    }
    let outcome_missing = records
        .iter()
        .filter_map(ChainEntry::as_decision)
        .filter(|r| r.is_allow())
        .filter_map(|r| {
            let id = r.payload.credential_id.as_ref()?;
            let expired = r.payload.credential_expires_at.is_none_or(|exp| exp <= now);
            (expired && !known.contains(id)).then(|| id.clone())
        })
        .collect();
    Ok(ChainReport {
        records: records.len(),
        head_seq,
        head_hash: prev,
        outcome_missing,
        outcome_unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyAlgorithm;
    use ed25519_dalek::{Signer, SigningKey};

    struct Key(SigningKey);

    impl EvidenceSigner for Key {
        fn key_id(&self) -> &'static str {
            "ev-1"
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PortError> {
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
    }

    fn payload(seq: i64, prev: &str) -> AgentDecisionPayload {
        AgentDecisionPayload {
            record_id: format!("r-{seq}"),
            tenant_id: "t".into(),
            partition_id: 0,
            seq,
            prev_hash: prev.into(),
            kind: KIND_AGENT_DECISION.into(),
            hash_alg: HASH_ALG_V2.into(),
            key_id: "ev-1".into(),
            actor: Actor {
                agent_id: "a".into(),
                identity_key: "oidc:i#a".into(),
            },
            chain: vec!["m".into()],
            mandate_id: "m".into(),
            purpose: "p".into(),
            consent_refs: vec![],
            action: "send_reminder".into(),
            request_id: format!("q-{seq}"),
            subject_pseudonym: "psn:x".into(),
            params_mac: None,
            review_action_hash: None,
            policy_versions: PolicyVersions {
                cedar: "c".into(),
                cel: None,
                packs: vec![],
                tools: None,
                build: "b".into(),
            },
            signals: vec![],
            pre_commit_decision: Decision::Block,
            policy_decision: Decision::Block,
            returned_decision: Decision::Block,
            obligations: vec![],
            credential_id: None,
            credential_expires_at: None,
            send_by: None,
            time_sync: SyncStatus::Unknown.into(),
            ts: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        }
    }

    fn chain(n: i64, key: &Key) -> Vec<AgentDecisionRecord> {
        let mut prev = GENESIS.to_string();
        (1..=n)
            .map(|seq| {
                let record = seal(payload(seq, &prev), key).unwrap();
                prev.clone_from(&record.hash);
                record
            })
            .collect()
    }

    fn keys(key: &Key) -> BTreeMap<String, PublicKey> {
        BTreeMap::from([(
            "ev-1".to_string(),
            PublicKey {
                kid: "ev-1".into(),
                algorithm: KeyAlgorithm::Ed25519,
                bytes: key.0.verifying_key().to_bytes(),
            },
        )])
    }

    #[test]
    fn records_without_a_tool_registry_keep_their_canonical_bytes() {
        let old = payload(1, GENESIS);
        let json = serde_json::to_value(&old.policy_versions).unwrap();
        assert!(json.get("tools").is_none(), "{json}");
        let hash = payload_hash(&old).unwrap();

        let mut pinned = old.clone();
        pinned.policy_versions.tools = Some("sha256:tools".into());
        assert_ne!(payload_hash(&pinned).unwrap(), hash);
        let back: PolicyVersions =
            serde_json::from_value(serde_json::to_value(&pinned.policy_versions).unwrap()).unwrap();
        assert_eq!(back, pinned.policy_versions);
    }

    /// Three allows (credentials c-1..c-3, expired by `now`).
    fn allows(key: &Key) -> Vec<AgentDecisionRecord> {
        let mut prev = GENESIS.to_string();
        (1..=3)
            .map(|seq| {
                let mut p = payload(seq, &prev);
                p.pre_commit_decision = Decision::Pass;
                p.policy_decision = Decision::Pass;
                p.returned_decision = Decision::Pass;
                p.credential_id = Some(format!("c-{seq}"));
                p.credential_expires_at = Some(DateTime::from_timestamp(1_790_000_000, 0).unwrap());
                let record = seal(p, key).unwrap();
                prev.clone_from(&record.hash);
                record
            })
            .collect()
    }

    #[test]
    fn outcomes_are_missing_or_unknown_an_invalid_one_fails_and_v1_still_verifies() {
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_100, 0).unwrap();
        let records = allows(&key);
        let at = DateTime::from_timestamp(1_790_000_001, 0).unwrap();

        // c-1: a v1 (pre-H5b) outcome, signed without a reason.
        let v1_sig = key
            .sign(&outcome_message(
                "c-1",
                &records[0].hash,
                Outcome::Delivered,
                None,
                at,
            ))
            .unwrap();
        let v1 = OutcomeRecord {
            tenant_id: "t".into(),
            credential_id: "c-1".into(),
            record_hash: records[0].hash.clone(),
            outcome: Outcome::Delivered,
            reason: None,
            ts: at,
            key_id: "ev-1".into(),
            sig: hex::encode(v1_sig),
        };
        // c-2: a v2 `unknown` outcome with its reason.
        let unknown = sign_outcome(
            "t",
            "c-2",
            &records[1].hash,
            Outcome::Unknown,
            "timeout_after_send",
            at,
            &key,
        )
        .unwrap();
        // c-3: no outcome at all (a crash between commit and forward).
        let report = verify_chain(
            &records,
            &keys(&key),
            None,
            &[v1.clone(), unknown.clone()],
            now,
        )
        .unwrap();
        assert_eq!(report.outcome_missing, vec!["c-3".to_string()]);
        assert_eq!(report.outcome_unknown, vec!["c-2".to_string()]);

        // A rewritten reason or outcome no longer verifies: the chain fails.
        let invalid = |credential_id: &str| {
            Err(ChainError::Outcome {
                credential_id: credential_id.into(),
            })
        };
        let mut reason_edited = unknown.clone();
        reason_edited.reason = Some("provider_202".into());
        let mut outcome_edited = unknown;
        outcome_edited.outcome = Outcome::Delivered;
        for edited in [reason_edited, outcome_edited] {
            assert_eq!(
                verify_chain(&records, &keys(&key), None, &[v1.clone(), edited], now),
                invalid("c-2")
            );
        }
        // A v1 row cannot be upgraded by adding a reason.
        let mut upgraded = v1;
        upgraded.reason = Some("provider_202".into());
        assert_eq!(
            verify_chain(&records, &keys(&key), None, &[upgraded], now),
            invalid("c-1")
        );
    }

    /// Evidence written under a development clock (`time_sync: dev_fixed`)
    /// is refused unless verifying a development stack, even when signed
    /// with a production key; the status maps from `SyncStatus::DevFixed`.
    #[test]
    fn dev_clock_evidence_is_refused_unless_verifying_a_dev_stack() {
        let dev_time = TimeSync::from(SyncStatus::DevFixed);
        assert!(dev_time.is_dev_fixed());
        assert_eq!(dev_time.status, DEV_FIXED);
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        let mut prev = GENESIS.to_string();
        let records: Vec<_> = (1..=2)
            .map(|seq| {
                let mut p = payload(seq, &prev);
                p.time_sync = dev_time.clone();
                let record = seal(p, &key).unwrap();
                prev.clone_from(&record.hash);
                record
            })
            .collect();
        assert!(matches!(
            verify_chain(&records, &keys(&key), None, &[], now),
            Err(ChainError::DevClock { seq: 1 })
        ));
        assert!(check_record_signature(&records[0], &keys(&key), false).is_err());
        verify_dev_chain(&records, &keys(&key), None, &[], now).expect("a dev stack");
    }

    #[test]
    fn dev_signed_evidence_is_refused_unless_explicitly_verifying_a_dev_stack() {
        struct DevSigner(SigningKey);
        impl EvidenceSigner for DevSigner {
            fn key_id(&self) -> &'static str {
                "dev-evidence-1"
            }
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PortError> {
                Ok(self.0.sign(message).to_bytes().to_vec())
            }
        }
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let dev = DevSigner(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        let mut prev = GENESIS.to_string();
        let records: Vec<_> = (1..=2)
            .map(|seq| {
                let mut p = payload(seq, &prev);
                p.key_id = "dev-evidence-1".into();
                let record = seal(p, &dev).unwrap();
                prev.clone_from(&record.hash);
                record
            })
            .collect();
        let mut dev_keys = keys(&key);
        let public = dev_keys.remove("ev-1").unwrap();
        dev_keys.insert(
            "dev-evidence-1".into(),
            PublicKey {
                kid: "dev-evidence-1".into(),
                ..public
            },
        );
        assert!(matches!(
            verify_chain(&records, &dev_keys, None, &[], now),
            Err(ChainError::DevKey { seq: 1, .. })
        ));
        verify_dev_chain(&records, &dev_keys, None, &[], now)
            .expect("a dev stack verifies its own");
    }

    #[test]
    fn outcome_values_and_reason_codes() {
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::parse(outcome.as_str()), Some(outcome));
        }
        assert_eq!(Outcome::parse("maybe"), None);
        assert!(!Outcome::Unknown.is_final() && Outcome::NotExecuted.is_final());
        assert!(is_reason_code("send_by_passed"));
        for bad in [
            "",
            "Timeout",
            "provider 409",
            "+919876543210",
            &"a".repeat(65),
        ] {
            assert!(!is_reason_code(bad), "{bad}");
        }
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        assert!(sign_outcome("t", "c", "h", Outcome::Failed, "call +91 98765", now, &key).is_err());
    }

    #[test]
    fn verifier_detects_each_kind_of_tampering() {
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        let good = chain(3, &key);
        let report = verify_chain(&good, &keys(&key), None, &[], now).unwrap();
        assert_eq!((report.records, report.head_seq), (3, 3));

        let mut edited = good.clone();
        edited[1].payload.action = "place_call".into();
        assert!(matches!(
            verify_chain(&edited, &keys(&key), None, &[], now),
            Err(ChainError::Hash { seq: 2 })
        ));

        let mut relinked = good.clone();
        relinked.remove(1);
        assert!(matches!(
            verify_chain(&relinked, &keys(&key), None, &[], now),
            Err(ChainError::Gap { .. })
        ));

        // Re-hashed by someone without the evidence key: signature fails.
        let impostor = Key(SigningKey::from_bytes(&[5u8; 32]));
        let mut forged = good.clone();
        forged[2] = seal(payload(3, &good[1].hash), &impostor).unwrap();
        assert!(matches!(
            verify_chain(&forged, &keys(&key), None, &[], now),
            Err(ChainError::Signature { seq: 3, .. })
        ));

        // A different key id cannot be swapped in: key_id is hashed.
        let mut rekeyed = good.clone();
        rekeyed[0].payload.key_id = "ev-2".into();
        assert!(verify_chain(&rekeyed, &keys(&key), None, &[], now).is_err());

        // Truncation is detected only against a known head.
        assert!(verify_chain(&good[..2], &keys(&key), None, &[], now).is_ok());
        assert!(matches!(
            verify_chain(&good[..2], &keys(&key), Some((3, &good[2].hash)), &[], now),
            Err(ChainError::Head { .. })
        ));
    }

    #[test]
    fn a_segment_verifies_from_the_record_it_follows() {
        let key = Key(SigningKey::from_bytes(&[4u8; 32]));
        let now = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        let good = chain(5, &key);
        let start = SegmentStart {
            seq: 2,
            hash: &good[1].hash,
        };
        let verify = |records: &[AgentDecisionRecord], start| {
            verify_segment(records, start, &keys(&key), None, &[], now, DevKeys::Refuse)
        };

        let report = verify(&good[2..], start).unwrap();
        assert_eq!((report.records, report.head_seq), (3, 5));
        assert_eq!(report.head_hash, good[4].hash);
        // From genesis it is the same as verify_chain.
        assert_eq!(
            verify(&good, SegmentStart::GENESIS).unwrap(),
            verify_chain(&good, &keys(&key), None, &[], now).unwrap()
        );
        // An empty segment reports its start as the head.
        assert_eq!(verify(&[], start).unwrap().head_seq, 2);

        // A segment that does not follow the stated record is refused.
        let wrong = SegmentStart {
            seq: 2,
            hash: &good[0].hash,
        };
        assert!(matches!(
            verify(&good[2..], wrong),
            Err(ChainError::Link { seq: 3 })
        ));
        // So is one that skips its first record.
        assert!(matches!(
            verify(&good[3..], start),
            Err(ChainError::Gap {
                seq: 4,
                expected: 3
            })
        ));
        // And the segment still needs a head to detect a cut tail.
        assert!(matches!(
            verify_segment(
                &good[2..4],
                start,
                &keys(&key),
                Some((5, &good[4].hash)),
                &[],
                now,
                DevKeys::Refuse
            ),
            Err(ChainError::Head { .. })
        ));
    }

    fn revocation_after(chain: &[AgentDecisionRecord], key: &Key) -> RevocationRecord {
        let head = chain.last().unwrap();
        let draft = RevocationDraft {
            tenant_id: "t".into(),
            partition_id: 0,
            source_system: "lms".into(),
            event_id: "pay-1".into(),
            event_digest: format!("sha256-jcs-v1:{}", "ab".repeat(32)),
            event_type: "loan.paid".into(),
            record_pseudonym: "psn:00".into(),
            occurred_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
            revoked: vec!["m".into()],
            revoked_at: DateTime::from_timestamp(1_790_000_001, 0).unwrap(),
        };
        let now = crate::TrustedNow {
            utc: DateTime::from_timestamp(1_790_000_002, 0).unwrap(),
            sync: SyncStatus::Unknown,
        };
        let payload = draft.complete(head.payload.seq + 1, &head.hash, "ev-1", now);
        crate::chain_record::seal_revocation(payload, key).unwrap()
    }

    /// ADR-012 §7: a revocation takes its place in the chain like a
    /// decision, and the chain of both kinds verifies as one.
    #[test]
    fn decisions_and_revocations_form_one_chain() {
        let key = Key(SigningKey::from_bytes(&[3u8; 32]));
        let decisions = chain(2, &key);
        let revocation = revocation_after(&decisions, &key);
        assert_eq!(revocation.payload.kind, KIND_MANDATE_REVOCATION);
        let mut records: Vec<ChainRecord> = decisions
            .iter()
            .cloned()
            .map(ChainRecord::Decision)
            .collect();
        records.push(ChainRecord::Revocation(revocation.clone()));
        let report = verify_chain(
            &records,
            &keys(&key),
            Some((3, &revocation.hash)),
            &[],
            Utc::now(),
        )
        .expect("one chain");
        assert_eq!((report.records, report.head_seq), (3, 3));

        // Read back from JSON by its kind, whole.
        let line = serde_json::to_string(&records[2]).unwrap();
        assert_eq!(
            serde_json::from_str::<ChainRecord>(&line).unwrap(),
            records[2]
        );
        let line = serde_json::to_string(&records[0]).unwrap();
        assert_eq!(
            serde_json::from_str::<ChainRecord>(&line).unwrap(),
            records[0]
        );

        // Tampered: any change to its content breaks its hash.
        let mut tampered = revocation.clone();
        tampered.payload.revoked.clear();
        records[2] = ChainRecord::Revocation(tampered);
        assert_eq!(
            verify_chain(&records, &keys(&key), None, &[], Utc::now()),
            Err(ChainError::Hash { seq: 3 })
        );
    }

    /// A revocation states its event by exactly one well-formed digest: the
    /// tagged `event_digest`, or the legacy `event_sha256` of records written
    /// before it. Both, neither or a malformed one is refused even though
    /// the signature is genuine.
    #[test]
    fn a_revocation_states_exactly_one_digest() {
        let key = Key(SigningKey::from_bytes(&[3u8; 32]));
        let decisions = chain(1, &key);
        let good = revocation_after(&decisions, &key);
        let keys = keys(&key);
        assert_eq!(check_record_signature(&good, &keys, false), Ok(()));
        assert!(good.payload.event_digest.is_some());

        let legacy_hex = "ab".repeat(32);
        let reseal = |edit: &dyn Fn(&mut crate::chain_record::RevocationPayload)| {
            let mut payload = good.payload.clone();
            edit(&mut payload);
            crate::chain_record::seal_revocation(payload, &key).unwrap()
        };
        // The legacy form, as it was written, is still accepted.
        let legacy = reseal(&|p| {
            p.event_digest = None;
            p.event_sha256 = Some(legacy_hex.clone());
        });
        assert_eq!(check_record_signature(&legacy, &keys, false), Ok(()));

        let tag = |hex: String| Some(format!("sha256-jcs-v1:{hex}"));
        let edits: Vec<(&str, Option<String>, Option<String>)> = vec![
            (
                "both",
                good.payload.event_digest.clone(),
                Some("ab".repeat(32)),
            ),
            ("neither", None, None),
            ("short", tag("ab".into()), None),
            (
                "unknown tag",
                Some(format!("sha512:{}", "ab".repeat(32))),
                None,
            ),
            ("upper case", tag("AB".repeat(32)), None),
        ];
        for (what, digest, sha) in edits {
            let record = reseal(&|p| {
                p.event_digest.clone_from(&digest);
                p.event_sha256.clone_from(&sha);
            });
            assert!(
                matches!(
                    check_record_signature(&record, &keys, false),
                    Err(ChainError::Form { seq: 2, .. })
                ),
                "{what}"
            );
        }
    }

    /// An agent-state record's own rules (spec §4.5) hold even when its hash
    /// and signature are genuine: a signer that wrote one of these wrote
    /// something that is not evidence of a change.
    // One table of broken records beside the good ones: splitting it would
    // hide which case is which.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn an_agent_state_record_must_be_a_real_change() {
        use crate::chain_record::{seal_agent_state, AgentStateDraft};
        use kavach_domain::{AgentState, ReasonCode};
        let key = Key(SigningKey::from_bytes(&[3u8; 32]));
        let base = AgentStateDraft {
            tenant_id: "t".into(),
            partition_id: 0,
            agent_id: "a".into(),
            change_no: 1,
            from_state: AgentState::Active,
            to_state: AgentState::Quarantined,
            reason_code: ReasonCode::RogueBehaviour,
            reason_digest: Some(format!("mac:{}", "ab".repeat(32))),
            changed_by: "ops-1".into(),
            approved_by: None,
            change_request_id: None,
            changed_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        };
        let now = crate::TrustedNow {
            utc: DateTime::from_timestamp(1_790_000_001, 0).unwrap(),
            sync: SyncStatus::Unknown,
        };
        let sealed = |draft: &AgentStateDraft| {
            let payload = draft.complete(1, GENESIS, key.key_id(), now);
            seal_agent_state(payload, &key).unwrap()
        };
        assert_eq!(
            check_record_signature(&sealed(&base), &keys(&key), false),
            Ok(())
        );
        let loosen = |approver: Option<&str>| AgentStateDraft {
            from_state: AgentState::Quarantined,
            to_state: AgentState::Active,
            approved_by: approver.map(String::from),
            ..base.clone()
        };
        assert_eq!(
            check_record_signature(&sealed(&loosen(Some("ops-2"))), &keys(&key), false),
            Ok(())
        );
        let broken: Vec<(&str, AgentStateDraft)> = vec![
            (
                "change 0",
                AgentStateDraft {
                    change_no: 0,
                    ..base.clone()
                },
            ),
            (
                "no change",
                AgentStateDraft {
                    to_state: AgentState::Active,
                    ..base.clone()
                },
            ),
            (
                "from revoked",
                AgentStateDraft {
                    from_state: AgentState::Revoked,
                    to_state: AgentState::Active,
                    approved_by: Some("ops-2".into()),
                    ..base.clone()
                },
            ),
            (
                "short digest",
                AgentStateDraft {
                    reason_digest: Some("mac:ab".into()),
                    ..base.clone()
                },
            ),
            (
                "tightening with an approver",
                AgentStateDraft {
                    approved_by: Some("ops-2".into()),
                    ..base.clone()
                },
            ),
            ("loosening without one", loosen(None)),
            (
                "a request id on a tightening",
                AgentStateDraft {
                    change_request_id: Some("cr-1".into()),
                    ..base.clone()
                },
            ),
            (
                "an empty request id",
                AgentStateDraft {
                    change_request_id: Some(String::new()),
                    ..loosen(Some("ops-2"))
                },
            ),
            ("approving one's own change", loosen(Some("ops-1"))),
        ];
        for (what, draft) in broken {
            assert!(
                matches!(
                    check_record_signature(&sealed(&draft), &keys(&key), false),
                    Err(ChainError::Form { .. })
                ),
                "{what}"
            );
        }
    }

    /// A record that states a hash algorithm this verifier does not know is
    /// refused, not hashed as `v2` and then judged by chance.
    #[test]
    fn an_unknown_hash_algorithm_is_refused() {
        let key = Key(SigningKey::from_bytes(&[3u8; 32]));
        let mut payload = payload(1, GENESIS);
        payload.hash_alg = "v9".into();
        let record = seal(payload, &key).unwrap();
        assert_eq!(
            check_record_signature(&record, &keys(&key), false),
            Err(ChainError::HashAlg {
                seq: 1,
                hash_alg: "v9".into()
            })
        );
    }

    /// A record is only ever read as the kind it signed; another kind, or
    /// one this build does not know, is refused, never skipped.
    #[test]
    fn a_record_is_never_read_as_another_kind() {
        let key = Key(SigningKey::from_bytes(&[3u8; 32]));
        let decisions = chain(1, &key);
        let revocation = revocation_after(&decisions, &key);

        let mut relabelled = serde_json::to_value(&revocation).unwrap();
        relabelled["kind"] = "agent_taint".into();
        let err = serde_json::from_value::<ChainRecord>(relabelled).unwrap_err();
        assert!(err.to_string().contains("does not know"), "{err}");
        let err = serde_json::from_value::<ChainRecord>(serde_json::json!({"seq": 1})).unwrap_err();
        assert!(err.to_string().contains("without a kind"), "{err}");

        // A decision whose signed kind says otherwise fails the kind check.
        let mut payload = payload(1, GENESIS);
        payload.kind = KIND_MANDATE_REVOCATION.into();
        let mislabelled = seal(payload, &key).unwrap();
        assert_eq!(
            check_record_signature(&mislabelled, &keys(&key), false),
            Err(ChainError::Kind {
                seq: 1,
                kind: KIND_MANDATE_REVOCATION.into()
            })
        );
    }
}
