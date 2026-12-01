//! The authorization core (ADR-003, ADR-007, H5a-4).
//!
//! Effective authority = verified mandate chain ∩ policy (Cedar) ∩ trusted
//! time ∩ stored counters, with the parameters checked for raw identifiers.
//! Two modes:
//!
//! - **Commit** (the gateway, in-process): the decision is written through
//!   the one-transaction evidence commit; only a committed allow yields a
//!   credential grant.
//! - **Pre-check** (`/v1/authorize`): the same decision, but nothing is
//!   reserved or recorded — it authorises nothing (metrics only).
//!
//! Every failure is BLOCK-shaped: a dependency that is down yields
//! `BLOCK` + `dependency_unavailable`, never an error a client could retry
//! or forward on.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Duration, FixedOffset, NaiveDate, NaiveTime, TimeZone, Utc};
use kavach_authz::{ist_date, AgentAction, AgentAuthorizer, AgentState, AuthzRequest};
use kavach_domain::mandate::{is_capability_ref, Mandate, CONTACT_ACTIONS, CONTACT_FLOOR_TO_MIN};
use kavach_domain::Decision;
use kavach_keys::SubjectKeys;
use kavach_mandate::VerifiedChain;
use kavach_ports::agent_evidence::{
    is_allow, sign_outcome, Actor, AgentDecisionPayload, AgentDecisionRecord, AgentEvidenceStore,
    CommitRequest, CommitResult, ContactReservation, EvidenceSigner, ModelInvocationAppend,
    Outcome, OutcomeRecord, PolicyVersions, RequestBinding, TimeSync, HASH_ALG_V2,
    KIND_AGENT_DECISION,
};
use kavach_ports::agent_state::{
    AgentStateChange, AgentStateStore, Recording, StoredAgentChange, StoredAgentState,
};
use kavach_ports::chain_record::{
    AgentStateDraft, AgentStateRecord, ModelInvocationDraft, ModelInvocationRecord,
    ModelInvocationRole, ModelOutcomeDraft, ModelOutcomeRecord, ModelOutcomeStatus,
    RevocationDraft, RevocationRecord,
};
use kavach_ports::outcome_resolution::{
    outcome_ref, sign_resolution, ResolutionDraft, ResolutionSource, ResolutionState,
};
use kavach_ports::{ErrorClass, PortError, StoredRevocation, TimeSource, TrustedNow};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::detect::{raw_identifier, reference_identifier};
use crate::tools::{ModelRole as RegisteredModelRole, ToolRegistry};

/// Loads and verifies a mandate (and its whole chain) by id.
pub trait MandateVerifier: Send + Sync {
    /// The mandate and its chain of ids from the root.
    fn verify(
        &self,
        tenant_id: &str,
        mandate_id: &str,
    ) -> impl Future<Output = Result<VerifiedChain, PortError>> + Send;

    /// Whether the exact tenant-scoped agent passport grants this action.
    /// This is an additional ceiling on mandate and Cedar authorization.
    fn passport_allows_action(&self, tenant_id: &str, agent_id: &str, action: &str) -> bool;
}

impl<K, R, C, S, E, T> MandateVerifier for kavach_mandate::MandateService<K, R, C, S, E, T>
where
    K: kavach_ports::KeyProvider,
    R: kavach_ports::ReplayGuard,
    C: kavach_ports::ConsentSource,
    S: kavach_ports::MandateStore,
    E: kavach_ports::EventBus,
    T: TimeSource,
{
    async fn verify(&self, tenant_id: &str, mandate_id: &str) -> Result<VerifiedChain, PortError> {
        let stored = self
            .store()
            .get(tenant_id, mandate_id)
            .await?
            .ok_or_else(|| PortError::rejected(format!("unknown mandate {mandate_id}")))?;
        self.verify_active_chain(&stored.token).await
    }

    fn passport_allows_action(&self, tenant_id: &str, agent_id: &str, action: &str) -> bool {
        kavach_mandate::MandateService::passport_allows_action(self, tenant_id, agent_id, action)
    }
}

impl<V: MandateVerifier> MandateVerifier for Arc<V> {
    fn verify(
        &self,
        tenant_id: &str,
        mandate_id: &str,
    ) -> impl Future<Output = Result<VerifiedChain, PortError>> + Send {
        V::verify(self, tenant_id, mandate_id)
    }

    fn passport_allows_action(&self, tenant_id: &str, agent_id: &str, action: &str) -> bool {
        V::passport_allows_action(self, tenant_id, agent_id, action)
    }
}

/// The authenticated agent (identity from the agent token). Its risk state
/// is not carried here: the core reads it from the store at every call
/// (ADR-013 §1), so nothing a caller holds can be stale.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub agent_id: String,
    pub identity_key: String,
}

/// A tool call, after the gateway extracted typed parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCall {
    pub mandate_id: String,
    pub action: String,
    pub request_id: String,
    /// D17 approval record presented by the caller; excluded from action
    /// parameter serialization and the exact-action digest.
    #[serde(skip)]
    pub approval_id: Option<String>,
    /// Separate D17 execution identity; excluded from action parameters/hash.
    #[serde(skip)]
    pub execution_id: Option<String>,
    pub subject_ref: String,
    pub channel: Option<String>,
    pub waiver_bps: Option<i64>,
    pub requested_fields: BTreeSet<String>,
    /// Other declared parameters (e.g. `template_id`); scanned like all
    /// string parameters.
    pub extra: BTreeMap<String, String>,
    /// Policy violations found by tool-registry extraction (reference-only,
    /// allowlist, range). Decided BLOCK and recorded by reason only; not part
    /// of the parameters.
    #[serde(skip)]
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Precheck,
    Commit,
}

/// How the commit went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitStatus {
    /// Pre-check: nothing written.
    NotRecorded,
    Committed,
    /// A retry of a committed request; its stored decision is returned.
    Replayed,
    /// The request id was used for different content (HTTP 409).
    Conflict,
    /// The evidence write failed; BLOCK, nothing recorded.
    Failed,
}

/// What the gateway may do with an allow: forward once, with this credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialGrant {
    pub credential_id: String,
    pub mandate_id: String,
    pub expires_at: DateTime<Utc>,
    pub send_by: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct Decided {
    pub decision: Decision,
    pub reasons: Vec<String>,
    pub status: CommitStatus,
    pub record: Option<AgentDecisionRecord>,
    /// Only for a committed (or replayed) allow.
    pub grant: Option<CredentialGrant>,
    /// Time spent in the evidence store's commit, when one was made (for
    /// the gateway's per-stage latency).
    pub commit_time: Option<std::time::Duration>,
}

impl Decided {
    /// True only for the call that created the record (`Committed`).
    /// **Forward-once ownership:** only this call may resolve, obtain a
    /// credential and forward; a replay (including a concurrent duplicate)
    /// returns the recorded outcome (even `unknown`), or is refused as in
    /// flight while the first call is still running.
    #[must_use]
    pub fn created(&self) -> bool {
        self.status == CommitStatus::Committed
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizeConfig {
    pub tenant_id: String,
    pub partition_id: i32,
    /// Lifetime of an injected credential (10–15 s: the gateway uses it at once).
    pub credential_ttl: Duration,
    /// Largest acceptable kernel clock error.
    pub max_clock_error_ms: u64,
}

impl Default for AuthorizeConfig {
    fn default() -> Self {
        Self {
            tenant_id: "default".into(),
            partition_id: 0,
            credential_ttl: Duration::seconds(15),
            max_clock_error_ms: kavach_mandate::DEFAULT_MAX_CLOCK_ERROR_MS,
        }
    }
}

/// Digest of the compiled-in agent policies and schema, the tool registry
/// and the build.
#[must_use]
pub fn policy_versions(tools: &ToolRegistry) -> PolicyVersions {
    let mut hasher = Sha256::new();
    hasher.update(kavach_authz::AGENT_SCHEMA.as_bytes());
    hasher.update(b"\n--\n");
    hasher.update(kavach_authz::AGENT_POLICIES.as_bytes());
    PolicyVersions {
        cedar: format!("sha256:{:x}", hasher.finalize()),
        cel: None,
        packs: Vec::new(),
        tools: Some(tools.digest().to_string()),
        build: concat!("kavach-dataplane/", env!("CARGO_PKG_VERSION")).into(),
    }
}

/// `request_id`: 1–128 characters of `[A-Za-z0-9._:-]`.
pub fn validate_request_id(request_id: &str) -> Result<(), PortError> {
    let ok = (1..=128).contains(&request_id.len())
        && request_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'));
    if ok {
        Ok(())
    } else {
        Err(PortError::invalid(
            "request_id must be 1-128 characters of [A-Za-z0-9._:-]",
        ))
    }
}

const IST_OFFSET_SECONDS: i32 = 5 * 3600 + 30 * 60;

/// `minute` of the IST day `date`, as UTC.
fn ist_minute_to_utc(date: NaiveDate, minute: u16) -> DateTime<Utc> {
    let ist = FixedOffset::east_opt(IST_OFFSET_SECONDS).expect("valid offset");
    let midnight = ist
        .from_local_datetime(&date.and_time(NaiveTime::MIN))
        .single()
        .expect("IST has no gaps");
    (midnight + Duration::minutes(i64::from(minute))).with_timezone(&Utc)
}

/// The state an agent acts under, from the states read for it and for the
/// holders of its mandate chain: its own, or the most severe stopped state of
/// any holder, whichever is more severe. An agent the answer does not
/// mention is `Unavailable`, never `Active`: a call is not allowed on a
/// state nobody read.
pub fn resolve_state(
    agent_id: &str,
    holders: &[String],
    states: &BTreeMap<String, AgentState>,
) -> Result<AgentState, PortError> {
    let mut effective = *states
        .get(agent_id)
        .ok_or_else(|| PortError::unavailable("no agent state was read for the agent"))?;
    for holder in holders {
        let state = *states
            .get(holder)
            .ok_or_else(|| PortError::unavailable("no agent state was read for a holder"))?;
        if state.is_stopped() && state > effective {
            effective = state;
        }
    }
    Ok(effective)
}

/// What changing an agent's state did.
#[derive(Debug, Clone)]
pub struct AppliedStateChange {
    pub state: StoredAgentState,
    /// The change's evidence record, if it is written.
    pub record: Option<AgentStateRecord>,
    /// Why it is not, for a tightening whose record the reconciler will
    /// write.
    pub record_error: Option<String>,
}

/// Why a decided call may no longer go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StillAuthorised {
    /// The mandate (or an ancestor) is revoked, expired or unknown.
    MandateGone,
    /// The agent, or a holder in its chain, is restricted, quarantined or
    /// revoked.
    AgentStopped,
    /// A store could not be read.
    Unavailable,
}

pub struct AuthorizeCore<V, S> {
    verifier: V,
    store: Arc<S>,
    tools: Arc<ToolRegistry>,
    authorizer: AgentAuthorizer,
    subject_keys: SubjectKeys,
    signer: Box<dyn EvidenceSigner>,
    clock: Box<dyn TimeSource>,
    config: AuthorizeConfig,
    versions: PolicyVersions,
    prechecks: AtomicU64,
}

/// Facts gathered before the policy decision.
struct Assessment {
    pseudonym: String,
    params_mac: Option<String>,
    violations: Vec<String>,
    now: TrustedNow,
}

impl<V: MandateVerifier, S: AgentEvidenceStore + AgentStateStore> AuthorizeCore<V, S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        verifier: V,
        store: Arc<S>,
        tools: Arc<ToolRegistry>,
        subject_keys: SubjectKeys,
        signer: Box<dyn EvidenceSigner>,
        clock: Box<dyn TimeSource>,
        config: AuthorizeConfig,
    ) -> Result<Self, PortError> {
        let authorizer = AgentAuthorizer::bundled()
            .map_err(|e| PortError::invalid(format!("agent policies: {e}")))?;
        Ok(Self {
            versions: policy_versions(&tools),
            verifier,
            store,
            tools,
            authorizer,
            subject_keys,
            signer,
            clock,
            config,
            prechecks: AtomicU64::new(0),
        })
    }

    /// Pre-checks answered so far (metrics; they are never recorded).
    pub fn prechecks(&self) -> u64 {
        self.prechecks.load(Ordering::Relaxed)
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Records what happened after an allow (signed with the evidence key,
    /// with a reason code; append-only, once per credential).
    pub async fn record_outcome(
        &self,
        record: &AgentDecisionRecord,
        outcome: Outcome,
        reason: &str,
    ) -> Result<OutcomeRecord, PortError> {
        let credential_id = record
            .payload
            .credential_id
            .as_deref()
            .filter(|_| record.is_allow())
            .ok_or_else(|| PortError::invalid("outcomes are recorded only for allows"))?;
        let written = sign_outcome(
            &record.payload.tenant_id,
            credential_id,
            &record.hash,
            outcome,
            reason,
            self.clock.now().utc,
            &*self.signer,
        )?;
        self.store.record_outcome(written.clone()).await?;
        Ok(written)
    }

    /// Writes the evidence-chain record of a revocation by a system-of-record
    /// event (ADR-012 §7), signed with the evidence key at trusted time, in
    /// this core's partition. The loan is named only by its keyed pseudonym.
    /// Idempotent by event: the same revocation again returns its record.
    pub async fn record_revocation(
        &self,
        revocation: &StoredRevocation,
    ) -> Result<RevocationRecord, PortError> {
        let draft = RevocationDraft {
            tenant_id: revocation.tenant_id.clone(),
            partition_id: self.config.partition_id,
            source_system: revocation.system.clone(),
            event_id: revocation.event_id.clone(),
            event_digest: revocation.event_digest.clone(),
            event_type: revocation.event_type.clone(),
            record_pseudonym: self.subject_keys.record_pseudonym(
                &revocation.tenant_id,
                &revocation.system,
                &revocation.record_ref,
            ),
            occurred_at: revocation.occurred_at,
            revoked: revocation.revoked.clone(),
            revoked_at: revocation.revoked_at,
        };
        self.store
            .append_revocation(draft, &*self.clock, &*self.signer)
            .await
    }

    /// The recorded outcome for a credential, if any.
    /// Writes the evidence-chain record of a change of an agent's state
    /// (ADR-013 §4), signed with the evidence key at trusted time, in this
    /// core's partition. The operator's free text is never in the record:
    /// it holds a keyed digest of it. Idempotent by `(agent, change_no)`:
    /// the same change again returns its record.
    pub async fn record_agent_change(
        &self,
        change: &StoredAgentChange,
    ) -> Result<AgentStateRecord, PortError> {
        let draft = AgentStateDraft {
            tenant_id: change.tenant_id.clone(),
            partition_id: self.config.partition_id,
            agent_id: change.agent_id.clone(),
            change_no: change.change_no,
            from_state: change.from_state,
            to_state: change.to_state,
            reason_code: change.reason_code,
            reason_digest: (!change.note.is_empty()).then(|| {
                self.subject_keys.reason_digest(
                    &change.tenant_id,
                    &change.agent_id,
                    change.change_no,
                    &change.note,
                )
            }),
            changed_by: change.changed_by.clone(),
            approved_by: change.approved_by.clone(),
            change_request_id: change.change_request_id.clone(),
            changed_at: change.changed_at,
        };
        self.store
            .append_agent_state(draft, &*self.clock, &*self.signer)
            .await
    }

    /// Changes an agent's state (ADR-013 §3), and records the change.
    ///
    /// - **Tightening** takes effect first and its record follows: stopping
    ///   never waits on the evidence chain. If the record cannot be written
    ///   now, the change stands and the reconciler writes it
    ///   (`record_error` says why).
    /// - **Loosening** is written with its record in one step: if the
    ///   record cannot be written, nothing changes, because authority is
    ///   never given back without evidence.
    ///
    /// The rules (revoked is final, a loosening needs a different approver)
    /// are the store's, and the database's.
    pub async fn change_agent_state(
        &self,
        change: AgentStateChange,
    ) -> Result<AppliedStateChange, PortError> {
        let from = self
            .store
            .states(&change.tenant_id, std::slice::from_ref(&change.agent_id))
            .await?
            .get(&change.agent_id)
            .copied()
            .ok_or_else(|| PortError::unavailable("agent state was not read"))?;
        if from.loosens_to(change.to) {
            let (tenant, agent, note) = (
                change.tenant_id.clone(),
                change.agent_id.clone(),
                change.note.clone(),
            );
            let keys = &self.subject_keys;
            let digest = move |n: i64| keys.reason_digest(&tenant, &agent, n, &note);
            let digest = |n: i64| Some(digest(n));
            let (state, record) = self
                .store
                .set_recorded(
                    change,
                    Recording {
                        partition_id: self.config.partition_id,
                        clock: &*self.clock,
                        signer: &*self.signer,
                        reason_digest: &digest,
                    },
                )
                .await?;
            return Ok(AppliedStateChange {
                state,
                record: Some(record),
                record_error: None,
            });
        }
        let state = self.store.set(change).await?;
        let stored = StoredAgentChange {
            tenant_id: state.tenant_id.clone(),
            agent_id: state.agent_id.clone(),
            change_no: state.change_no,
            from_state: from,
            to_state: state.state,
            reason_code: state.reason_code,
            note: state.note.clone(),
            changed_by: state.changed_by.clone(),
            approved_by: state.approved_by.clone(),
            change_request_id: state.change_request_id.clone(),
            changed_at: state.changed_at,
        };
        Ok(match self.record_agent_change(&stored).await {
            Ok(record) => AppliedStateChange {
                state,
                record: Some(record),
                record_error: None,
            },
            Err(err) => AppliedStateChange {
                state,
                record: None,
                record_error: Some(err.message),
            },
        })
    }

    pub async fn outcome(&self, credential_id: &str) -> Result<Option<OutcomeRecord>, PortError> {
        self.store
            .outcome(&self.config.tenant_id, credential_id)
            .await
    }

    /// Records an operator's one-person "delivered" attestation for an
    /// unknown outcome. The caller must authenticate and authorize the
    /// human, and provide only the digest of the reference; this method
    /// never accepts or stores the reference itself. It cannot resend or
    /// release the contact reservation.
    pub async fn attest_delivered(
        &self,
        credential_id: &str,
        reason: &str,
        reference_digest: &str,
        resolved_by: &str,
    ) -> Result<bool, PortError> {
        let outcome = self
            .outcome(credential_id)
            .await?
            .ok_or_else(|| PortError::rejected("outcome resolution: no outcome is recorded"))?;
        if outcome.outcome != Outcome::Unknown {
            return Err(PortError::rejected(
                "outcome resolution: only an unknown outcome is resolved",
            ));
        }
        let record = sign_resolution(
            ResolutionDraft {
                tenant_id: self.config.tenant_id.clone(),
                credential_id: credential_id.to_string(),
                outcome_ref: outcome_ref(&outcome),
                state: ResolutionState::ConfirmedDelivered,
                source: ResolutionSource::OperatorAttested,
                reason: reason.to_string(),
                evidence_digest: Some(reference_digest.to_string()),
                resolved_by: Some(resolved_by.to_string()),
                approved_by: None,
            },
            self.clock.now().utc,
            self.signer.as_ref(),
        )?;
        self.store.record_resolution(record).await
    }

    /// Records a two-person operator attestation that an unknown contact was
    /// not delivered. Identity distinctness is checked by the signed
    /// resolution form; authentication and change-request approval are the
    /// API's responsibility.
    pub async fn attest_not_delivered(
        &self,
        credential_id: &str,
        reason: &str,
        reference_digest: &str,
        resolved_by: &str,
        approved_by: &str,
    ) -> Result<bool, PortError> {
        let outcome = self
            .outcome(credential_id)
            .await?
            .ok_or_else(|| PortError::rejected("outcome resolution: no outcome is recorded"))?;
        if outcome.outcome != Outcome::Unknown {
            return Err(PortError::rejected(
                "outcome resolution: only an unknown outcome is resolved",
            ));
        }
        let record = sign_resolution(
            ResolutionDraft {
                tenant_id: self.config.tenant_id.clone(),
                credential_id: credential_id.to_string(),
                outcome_ref: outcome_ref(&outcome),
                state: ResolutionState::ConfirmedNotDelivered,
                source: ResolutionSource::OperatorAttested,
                reason: reason.to_string(),
                evidence_digest: Some(reference_digest.to_string()),
                resolved_by: Some(resolved_by.to_string()),
                approved_by: Some(approved_by.to_string()),
            },
            self.clock.now().utc,
            self.signer.as_ref(),
        )?;
        self.store.record_resolution(record).await
    }

    /// Records the two-person closure of a conflict in an unknown outcome's
    /// resolution history. Conflict-state validation is performed by the
    /// change-request path against its frozen binding; this signing method
    /// enforces the resolution form and never changes the send reservation.
    pub async fn resolve_outcome_conflict(
        &self,
        credential_id: &str,
        state: ResolutionState,
        reason: &str,
        reference_digest: &str,
        resolved_by: &str,
        approved_by: &str,
    ) -> Result<bool, PortError> {
        let outcome = self
            .outcome(credential_id)
            .await?
            .ok_or_else(|| PortError::rejected("outcome resolution: no outcome is recorded"))?;
        if outcome.outcome != Outcome::Unknown {
            return Err(PortError::rejected(
                "outcome resolution: only an unknown outcome is resolved",
            ));
        }
        let current = self
            .store
            .resolutions(&self.config.tenant_id, credential_id)
            .await?;
        if kavach_ports::outcome_resolution::governing(&current)
            != kavach_ports::outcome_resolution::Governing::Conflicted
        {
            return Err(PortError::rejected(
                "outcome resolution: only a conflicted outcome can be closed",
            ));
        }
        let record = sign_resolution(
            ResolutionDraft {
                tenant_id: self.config.tenant_id.clone(),
                credential_id: credential_id.to_string(),
                outcome_ref: outcome_ref(&outcome),
                state,
                source: ResolutionSource::ConflictResolution,
                reason: reason.to_string(),
                evidence_digest: Some(reference_digest.to_string()),
                resolved_by: Some(resolved_by.to_string()),
                approved_by: Some(approved_by.to_string()),
            },
            self.clock.now().utc,
            self.signer.as_ref(),
        )?;
        self.store.record_resolution(record).await
    }

    /// The tenant this core decides for.
    pub fn tenant_id(&self) -> &str {
        &self.config.tenant_id
    }

    /// Whether `mandate_id` still authorises: its whole chain verified
    /// again (signatures, stored status, expiry, every ancestor). The
    /// gateway asks just before minting a credential, so a mandate revoked
    /// after the decision was recorded gets no credential and nothing is
    /// sent (ADR-012 §5).
    pub async fn mandate_in_force(&self, mandate_id: &str) -> Result<(), PortError> {
        self.verifier
            .verify(&self.config.tenant_id, mandate_id)
            .await
            .map(|_| ())
    }

    /// The state `agent_id` acts under for a call on a mandate whose chain
    /// is held by `holders`: its own state, or the worst stopped state of
    /// any holder in the chain, whichever is more severe (ADR-013 §2). A
    /// restricted holder somewhere up the chain restricts nobody else.
    /// `Err` when the store cannot be read: a call is never allowed on a
    /// state nobody could read.
    pub async fn effective_state(
        &self,
        agent_id: &str,
        holders: &[String],
    ) -> Result<AgentState, PortError> {
        let mut ids: Vec<String> = Vec::with_capacity(holders.len() + 1);
        ids.push(agent_id.to_string());
        for holder in holders {
            if !ids.contains(holder) {
                ids.push(holder.clone());
            }
        }
        let states = self.store.states(&self.config.tenant_id, &ids).await?;
        resolve_state(agent_id, holders, &states)
    }

    /// Whether a call that was decided may still go: the mandate chain
    /// verifies again **and** neither the agent nor any holder in the chain
    /// has been stopped since. The gateway asks just before it mints a
    /// credential (ADR-012 §5, ADR-013 §6).
    pub async fn still_authorised(
        &self,
        agent_id: &str,
        mandate_id: &str,
    ) -> Result<(), StillAuthorised> {
        let chain = self
            .verifier
            .verify(&self.config.tenant_id, mandate_id)
            .await
            .map_err(|err| match err.class {
                ErrorClass::Unavailable => StillAuthorised::Unavailable,
                ErrorClass::Rejected | ErrorClass::Invalid => StillAuthorised::MandateGone,
            })?;
        match self.effective_state(agent_id, &chain.holders).await {
            Ok(state) if state.is_stopped() => Err(StillAuthorised::AgentStopped),
            // A restricted agent's effect was refused when it was decided;
            // if it became restricted since, stopping the send is the safe
            // reading of "no external effect".
            Ok(AgentState::Restricted) => Err(StillAuthorised::AgentStopped),
            Ok(_) => Ok(()),
            Err(_) => Err(StillAuthorised::Unavailable),
        }
    }

    /// The evidence signer, for the reconciler's own signed rows (ADR-017).
    pub(crate) fn evidence_signer(&self) -> &dyn EvidenceSigner {
        &*self.signer
    }

    /// The core's clock now, synced or not: what the evidence it writes is
    /// stamped with (each record also states the clock's sync status).
    pub fn clock_now(&self) -> DateTime<Utc> {
        self.clock.now().utc
    }

    /// Trusted time now, and whether it is synced within the configured
    /// error (the gateway re-checks `send_by` just before forwarding).
    pub fn trusted_now(&self) -> Option<DateTime<Utc>> {
        self.clock
            .now()
            .require_synced(self.config.max_clock_error_ms)
            .ok()
    }

    /// The tool registry this core decides under.
    pub fn tools(&self) -> &ToolRegistry {
        &self.tools
    }

    /// Computes the same tenant, agent and registry bound digest used by
    /// committed HUMAN_REVIEW evidence.
    pub fn review_action_digest(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
    ) -> Result<String, PortError> {
        let registry = self
            .versions
            .tools
            .as_deref()
            .ok_or_else(|| PortError::unavailable("tool registry digest is unavailable"))?;
        crate::review_action_hash(&self.config.tenant_id, agent, registry, call)
    }

    /// Decides a tool call. `Err` only for a malformed request (`Invalid`,
    /// HTTP 400); every other failure is a BLOCK-shaped `Decided`.
    pub async fn authorize(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        mode: Mode,
    ) -> Result<Decided, PortError> {
        self.authorize_with_task_taint(agent, call, mode, false)
            .await
    }

    /// Decides a tool call with server-derived task risk state. Callers must
    /// obtain `task_tainted` from the task-taint store, never from the request.
    pub async fn authorize_with_task_taint(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        mode: Mode,
        task_tainted: bool,
    ) -> Result<Decided, PortError> {
        self.authorize_inner(agent, call, mode, None, task_tainted)
            .await
    }

    /// Verifies a fixed model action against the active mandate, the exact
    /// tenant-scoped passport grant, Cedar and current agent state, then
    /// appends the signed invocation record. The caller may forward only
    /// when the returned decision is PASS and `created` is true.
    pub async fn authorize_model_invocation(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        role: ModelInvocationRole,
        model_digest: &str,
    ) -> Result<ModelInvocationAppend, PortError> {
        self.authorize_model_invocation_with_task_taint(agent, call, role, model_digest, false)
            .await
    }

    /// Model invocation variant carrying the server-derived taint state into
    /// the signed invocation signal set. Model output does not gain authority.
    #[allow(clippy::too_many_lines)] // one model call, mandate to signed record, read top to bottom
    pub async fn authorize_model_invocation_with_task_taint(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        role: ModelInvocationRole,
        model_digest: &str,
        task_tainted: bool,
    ) -> Result<ModelInvocationAppend, PortError> {
        validate_request_id(&call.request_id)?;
        if call.mandate_id.is_empty() || call.mandate_id.len() > 128 {
            return Err(PortError::invalid("mandate_id must be 1-128 bytes"));
        }
        if call.approval_id.is_some()
            || call.execution_id.is_some()
            || call.channel.is_some()
            || call.waiver_bps.is_some()
            || !call.requested_fields.is_empty()
            || call.extra.len() != 1
            || !call.extra.contains_key("prompt_digest")
        {
            return Err(PortError::invalid(
                "model calls require only a subject reference and prompt digest",
            ));
        }
        let expected_action = role.action();
        if call.action != expected_action {
            return Err(PortError::invalid(
                "model role does not match the registered action",
            ));
        }
        let registered = self
            .tools
            .for_action(expected_action)
            .ok_or_else(|| PortError::invalid("model action has no registered tool"))?;
        let expected_registered_role = match role {
            ModelInvocationRole::Collections => RegisteredModelRole::Collections,
            ModelInvocationRole::Translation => RegisteredModelRole::Translation,
        };
        if registered.model_role != Some(expected_registered_role) {
            return Err(PortError::invalid(
                "model role does not match the registered tool",
            ));
        }
        let prompt_digest = call
            .extra
            .get("prompt_digest")
            .ok_or_else(|| PortError::invalid("model prompt digest is missing"))?;
        let action = AgentAction::from_name(expected_action)
            .ok_or_else(|| PortError::invalid("model action is not recognized"))?;
        let assessment = self.assess(call)?;
        let tenant = &self.config.tenant_id;
        let (mut policy_decision, mut signals, mandate_chain) =
            match self.verifier.verify(tenant, &call.mandate_id).await {
                Err(error) => {
                    let reason = if error.class == ErrorClass::Unavailable {
                        "dependency_unavailable"
                    } else {
                        "mandate_invalid"
                    };
                    (Decision::Block, vec![reason.to_string()], Vec::new())
                }
                Ok(verified) => {
                    let chain = verified.ids.clone();
                    match self
                        .effective_state(&agent.agent_id, &verified.holders)
                        .await
                    {
                        Err(_) => (
                            Decision::Block,
                            vec!["dependency_unavailable".into()],
                            chain,
                        ),
                        Ok(state) => {
                            // No approval release lifts a model call: one
                            // evaluation, no AUTHZ-01 re-run.
                            let (mut decision, mut reasons, _) = self
                                .decide(
                                    agent,
                                    state,
                                    action,
                                    call,
                                    &verified.mandate,
                                    &assessment,
                                    task_tainted,
                                    false,
                                )
                                .await;
                            if task_tainted {
                                reasons.push("task_tainted".into());
                            }
                            if !self.verifier.passport_allows_action(
                                tenant,
                                &agent.agent_id,
                                expected_action,
                            ) {
                                decision = Decision::Block;
                                reasons.push("passport_action_not_granted".into());
                            }
                            (decision, reasons, chain)
                        }
                    }
                }
            };
        if task_tainted && !signals.iter().any(|signal| signal == "task_tainted") {
            signals.push("task_tainted".into());
        }
        if !assessment.violations.is_empty() {
            policy_decision = Decision::Block;
            signals.clone_from(&assessment.violations);
        }
        let draft = ModelInvocationDraft {
            tenant_id: tenant.clone(),
            partition_id: self.config.partition_id,
            actor: Actor {
                agent_id: agent.agent_id.clone(),
                identity_key: agent.identity_key.clone(),
            },
            mandate_chain,
            mandate_id: call.mandate_id.clone(),
            action: expected_action.into(),
            request_id: call.request_id.clone(),
            subject_pseudonym: assessment.pseudonym,
            model_role: role,
            model_digest: model_digest.into(),
            prompt_digest: prompt_digest.clone(),
            policy_versions: self.versions.clone(),
            policy_decision,
            returned_decision: policy_decision,
            signals,
        };
        self.store
            .append_model_invocation(draft, &*self.clock, &*self.signer)
            .await
    }

    /// Appends the digest-only result for a model invocation that was
    /// authorized and committed before provider forwarding.
    pub async fn record_model_outcome(
        &self,
        invocation: ModelInvocationRecord,
        status: ModelOutcomeStatus,
        response_digest: Option<String>,
        duration_ms: u32,
    ) -> Result<ModelOutcomeRecord, PortError> {
        self.store
            .append_model_outcome(
                ModelOutcomeDraft {
                    invocation,
                    status,
                    response_digest,
                    duration_ms,
                },
                &*self.clock,
                &*self.signer,
            )
            .await
    }

    /// Applies a durable, exact-action D17 release to a matching review.
    /// The release is only an input to this verifier: policy is reevaluated,
    /// and only a resulting HUMAN_REVIEW can be lifted.
    pub async fn authorize_released(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        release: &kavach_ports::ReviewReleaseRecord,
    ) -> Result<Decided, PortError> {
        self.authorize_released_with_task_taint(agent, call, release, false)
            .await
    }

    /// Exact-action release path with current server-derived task risk state.
    pub async fn authorize_released_with_task_taint(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        release: &kavach_ports::ReviewReleaseRecord,
        task_tainted: bool,
    ) -> Result<Decided, PortError> {
        self.authorize_inner(agent, call, Mode::Commit, Some(release), task_tainted)
            .await
    }

    async fn authorize_inner(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        mode: Mode,
        release: Option<&kavach_ports::ReviewReleaseRecord>,
        task_tainted: bool,
    ) -> Result<Decided, PortError> {
        validate_request_id(&call.request_id)?;
        let action = AgentAction::from_name(&call.action)
            .filter(|a| self.tools.for_action(a.name()).is_some())
            .ok_or_else(|| {
                PortError::invalid(format!("action {} has no registered tool", call.action))
            })?;
        let assessment = self.assess(call)?;
        let tenant = &self.config.tenant_id;

        let verified = self.verifier.verify(tenant, &call.mandate_id).await;
        // `approved`: Cedar's decision with `approval_valid = true`, computed
        // only when a release is presented.
        let (policy_decision, mut reasons, mandate_view, approved) = match verified {
            Err(err) => {
                let reason = if err.class == ErrorClass::Unavailable {
                    "dependency_unavailable"
                } else {
                    "mandate_invalid"
                };
                (Decision::Block, vec![reason.to_string()], None, None)
            }
            Ok(VerifiedChain {
                mandate,
                ids,
                holders,
            }) => match self.effective_state(&agent.agent_id, &holders).await {
                // Never allowed on a state nobody could read.
                Err(_) => (
                    Decision::Block,
                    vec!["dependency_unavailable".to_string()],
                    None,
                    None,
                ),
                Ok(state) => {
                    let (decision, mut reasons, approved) = self
                        .decide(
                            agent,
                            state,
                            action,
                            call,
                            &mandate,
                            &assessment,
                            task_tainted,
                            release.is_some(),
                        )
                        .await;
                    if task_tainted {
                        reasons.push("task_tainted".into());
                    }
                    if state != AgentState::Active {
                        reasons.push(format!("agent_state:{}", state.as_str()));
                    }
                    (decision, reasons, Some((mandate, ids)), approved)
                }
            },
        };

        let released = match release {
            Some(release) => self.valid_release(agent, call, release).await,
            None => None,
        };

        // The lift is Cedar's call, not ours (AUTHZ-01): a valid release
        // passes only if Cedar allows the call once approval is granted.
        let decision = match (released, approved) {
            (Some(_), Some(Decision::Pass)) => Decision::Pass,
            (Some(_), _) => {
                reasons.push("release_not_authorised".into());
                Decision::Block
            }
            (None, _) => policy_decision,
        };
        let released = released.filter(|_| decision == Decision::Pass);

        if mode == Mode::Precheck {
            self.prechecks.fetch_add(1, Ordering::Relaxed);
            return Ok(Decided {
                decision,
                reasons,
                status: CommitStatus::NotRecorded,
                record: None,
                grant: None,
                commit_time: None,
            });
        }
        Ok(self
            .commit(
                agent,
                action,
                call,
                assessment,
                policy_decision,
                decision,
                reasons,
                mandate_view.as_ref(),
                released.map(|r| r.single_use_credential_id.as_str()),
            )
            .await)
    }

    /// Pseudonym, params MAC and raw-identifier violations. A violating call
    /// gets no params MAC: only the reason and field are recorded.
    fn assess(&self, call: &ToolCall) -> Result<Assessment, PortError> {
        let tenant = &self.config.tenant_id;
        let mut violations = call.violations.clone();
        let subject_violation = "reference_only_violation:subject_ref".to_string();
        if !is_capability_ref(&call.subject_ref) && !violations.contains(&subject_violation) {
            violations.push(subject_violation);
        }
        let mut strings: Vec<(&str, &str)> = vec![("subject_ref", call.subject_ref.as_str())];
        if let Some(channel) = &call.channel {
            strings.push(("channel", channel));
        }
        strings.extend(
            call.requested_fields
                .iter()
                .map(|f| ("requested_fields", f.as_str())),
        );
        strings.extend(
            call.extra
                .iter()
                .filter(|(key, _)| key.as_str() != "prompt_digest")
                .map(|(key, value)| (key.as_str(), value.as_str())),
        );
        for (field, value) in strings {
            // The subject is reference-only: held to the stricter rule.
            let found = if field == "subject_ref" {
                reference_identifier(value)
            } else {
                raw_identifier(value)
            };
            if let Some(kind) = found {
                let reason = format!("raw_identifier:{field}:{kind}");
                if !violations.contains(&reason) {
                    violations.push(reason);
                }
            }
        }
        let params_mac = if violations.is_empty() {
            let canonical = kavach_ports::jcs::to_vec(call)?;
            Some(self.subject_keys.params_mac(tenant, &canonical))
        } else {
            None
        };
        Ok(Assessment {
            pseudonym: self.subject_keys.pseudonym(tenant, &call.subject_ref),
            params_mac,
            violations,
            now: self.clock.now(),
        })
    }

    /// The presented release, if it matches this call, this tenant, the
    /// exact action and the signed HUMAN_REVIEW record it was approved from.
    async fn valid_release<'r>(
        &self,
        agent: &AgentIdentity,
        call: &ToolCall,
        release: &'r kavach_ports::ReviewReleaseRecord,
    ) -> Option<&'r kavach_ports::ReviewReleaseRecord> {
        let tenant = &self.config.tenant_id;
        let expected_hash = self
            .versions
            .tools
            .as_deref()
            .and_then(|digest| crate::review_action_hash(tenant, agent, digest, call).ok());
        let source = self
            .store
            .get_by_request(tenant, &agent.agent_id, &call.request_id)
            .await
            .ok()
            .flatten();
        let valid = call.approval_id.as_deref() == Some(release.approval_id.as_str())
            && call.execution_id.as_deref() == Some(release.execution_id.as_str())
            && release.tenant_id == *tenant
            && expected_hash.as_deref() == Some(release.action_hash.as_str())
            && source.as_ref().is_some_and(|record| {
                record.payload.record_id == release.review_record_id
                    && record.payload.tenant_id == *tenant
                    && record.payload.actor.agent_id == agent.agent_id
                    && record.payload.policy_decision == Decision::HumanReview
                    && record.payload.returned_decision == Decision::HumanReview
                    && record.payload.review_action_hash.as_deref()
                        == Some(release.action_hash.as_str())
            });
        valid.then_some(release)
    }

    #[allow(clippy::too_many_arguments)] // one policy evaluation (`task_tainted` is an input); `with_approval` adds the AUTHZ-01 re-run
    async fn decide(
        &self,
        agent: &AgentIdentity,
        state: AgentState,
        action: AgentAction,
        call: &ToolCall,
        mandate: &Mandate,
        assessment: &Assessment,
        task_tainted: bool,
        with_approval: bool,
    ) -> (Decision, Vec<String>, Option<Decision>) {
        if !assessment.violations.is_empty() {
            return (Decision::Block, assessment.violations.clone(), None);
        }
        let Ok(now) = assessment
            .now
            .require_synced(self.config.max_clock_error_ms)
        else {
            return (
                Decision::Block,
                vec!["trusted_time_unavailable".into()],
                None,
            );
        };
        let Ok(contacts_today) = self
            .store
            .contacts_on(&self.config.tenant_id, &assessment.pseudonym, ist_date(now))
            .await
        else {
            return (Decision::Block, vec!["dependency_unavailable".into()], None);
        };
        let request = AuthzRequest {
            agent_id: &agent.agent_id,
            action,
            subject_ref: &call.subject_ref,
            mandate,
            requested_fields: call.requested_fields.clone(),
            channel: call.channel.clone(),
            waiver_bps: call.waiver_bps,
            contacts_today,
            task_tainted,
            agent_state: state,
            approval_valid: false,
            now,
        };
        let approved = with_approval.then(|| {
            self.authorizer
                .authorize(&AuthzRequest {
                    approval_valid: true,
                    ..request.clone()
                })
                .map_or(Decision::Block, |outcome| outcome.decision)
        });
        match self.authorizer.authorize(&request) {
            Ok(outcome) => {
                let mut reasons = outcome.reason_codes;
                reasons.extend(outcome.determining_policies);
                (outcome.decision, reasons, approved)
            }
            Err(_) => (
                Decision::Block,
                vec!["policy_evaluation_error".into()],
                approved,
            ),
        }
    }

    /// End of the contact window today: the earlier of the mandate window and
    /// the 19:00 IST floor (contact actions only).
    fn send_by(
        call: &ToolCall,
        mandate: Option<&Mandate>,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if !CONTACT_ACTIONS.contains(&call.action.as_str()) {
            return None;
        }
        let window_end = mandate
            .and_then(|m| m.window)
            .map_or(CONTACT_FLOOR_TO_MIN, |w| w.to_min.min(CONTACT_FLOOR_TO_MIN));
        Some(ist_minute_to_utc(ist_date(now), window_end))
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit(
        &self,
        agent: &AgentIdentity,
        action: AgentAction,
        call: &ToolCall,
        assessment: Assessment,
        policy_decision: Decision,
        decision: Decision,
        reasons: Vec<String>,
        mandate_view: Option<&(Mandate, Vec<String>)>,
        credential_id: Option<&str>,
    ) -> Decided {
        let request = self.commit_request(
            agent,
            action,
            call,
            assessment,
            policy_decision,
            decision,
            reasons,
            mandate_view,
            credential_id,
        );
        let started = std::time::Instant::now();
        let result = self
            .store
            .commit(request, self.clock.as_ref(), self.signer.as_ref())
            .await;
        Decided {
            commit_time: Some(started.elapsed()),
            ..decided(result)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_request(
        &self,
        agent: &AgentIdentity,
        action: AgentAction,
        call: &ToolCall,
        assessment: Assessment,
        policy_decision: Decision,
        decision: Decision,
        reasons: Vec<String>,
        mandate_view: Option<&(Mandate, Vec<String>)>,
        credential_id: Option<&str>,
    ) -> CommitRequest {
        let (mandate, chain) = match mandate_view {
            Some((m, c)) => (Some(m), c.clone()),
            None => (None, Vec::new()),
        };
        let contact = CONTACT_ACTIONS
            .contains(&action.name())
            .then(|| ContactReservation {
                ist_date: ist_date(assessment.now.utc),
                max_per_day: mandate
                    .and_then(|m| m.window)
                    .map_or(0, |w| u32::from(w.max_per_day)),
            });
        // Keep only the action digest on the signed review decision. The
        // canonical parameters are transient and zeroized by this helper.
        let (decision, reasons, review_action_hash) = if policy_decision == Decision::HumanReview {
            match self.versions.tools.as_deref().and_then(|registry_digest| {
                crate::review_action_hash(&self.config.tenant_id, agent, registry_digest, call).ok()
            }) {
                Some(action_hash) => (decision, reasons, Some(action_hash)),
                None => (
                    Decision::Block,
                    vec!["review_action_binding_unavailable".to_string()],
                    None,
                ),
            }
        } else {
            (decision, reasons, None)
        };
        let draft = AgentDecisionPayload {
            record_id: String::new(),
            tenant_id: self.config.tenant_id.clone(),
            partition_id: self.config.partition_id,
            seq: 0,
            prev_hash: String::new(),
            kind: KIND_AGENT_DECISION.into(),
            hash_alg: HASH_ALG_V2.into(),
            key_id: self.signer.key_id().into(),
            actor: Actor {
                agent_id: agent.agent_id.clone(),
                identity_key: agent.identity_key.clone(),
            },
            chain,
            mandate_id: call.mandate_id.clone(),
            purpose: mandate.map(|m| m.purpose.clone()).unwrap_or_default(),
            consent_refs: mandate
                .map(|m| m.consent_refs.iter().cloned().collect())
                .unwrap_or_default(),
            action: action.name().into(),
            request_id: call.request_id.clone(),
            subject_pseudonym: assessment.pseudonym.clone(),
            params_mac: assessment.params_mac.clone(),
            review_action_hash,
            policy_versions: self.versions.clone(),
            signals: reasons,
            pre_commit_decision: decision,
            policy_decision,
            returned_decision: decision,
            obligations: Vec::new(),
            credential_id: None,
            credential_expires_at: None,
            send_by: Self::send_by(call, mandate, assessment.now.utc),
            time_sync: TimeSync::from(assessment.now.sync),
            ts: assessment.now.utc,
        };
        CommitRequest {
            tenant_id: self.config.tenant_id.clone(),
            partition_id: self.config.partition_id,
            binding: RequestBinding {
                action: action.name().into(),
                params_mac: assessment.params_mac,
                subject_pseudonym: assessment.pseudonym,
                mandate_id: call.mandate_id.clone(),
                request_id: call.execution_id.as_ref().map(|_| call.request_id.clone()),
                approval_id: call.approval_id.clone(),
                execution_id: call.execution_id.clone(),
            },
            idempotency_key: call
                .execution_id
                .clone()
                .unwrap_or_else(|| call.request_id.clone()),
            draft,
            contact,
            // Unguessable; the credential is minted with this `jti`. An
            // action that sends nothing (a proposal, by this server's tool
            // registry, never by the request) gets none, released or not
            // (P1.15).
            credential_id: (!self.tools.sends_nothing(action.name())).then(|| {
                credential_id.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_owned)
            }),
            credential_ttl: self.config.credential_ttl,
            max_clock_error_ms: self.config.max_clock_error_ms,
        }
    }
}

/// Maps a commit result to the decision returned to the gateway.
fn decided(result: Result<CommitResult, PortError>) -> Decided {
    let (record, status) = match result {
        Ok(CommitResult::Committed(r)) => (*r, CommitStatus::Committed),
        Ok(CommitResult::Replayed(r)) => (*r, CommitStatus::Replayed),
        Ok(CommitResult::Conflict(r)) => {
            return Decided {
                decision: Decision::Block,
                reasons: vec!["request_id_conflict".into()],
                status: CommitStatus::Conflict,
                record: Some(*r),
                grant: None,
                commit_time: None,
            };
        }
        Err(_) => {
            return Decided {
                decision: Decision::Block,
                reasons: vec!["dependency_unavailable".into()],
                status: CommitStatus::Failed,
                record: None,
                grant: None,
                commit_time: None,
            };
        }
    };
    let grant = (is_allow(record.payload.returned_decision))
        .then(|| {
            Some(CredentialGrant {
                credential_id: record.payload.credential_id.clone()?,
                mandate_id: record.payload.mandate_id.clone(),
                expires_at: record.payload.credential_expires_at?,
                send_by: record.payload.send_by,
            })
        })
        .flatten();
    Decided {
        decision: record.payload.returned_decision,
        reasons: record.payload.signals.clone(),
        status,
        grant,
        record: Some(record),
        commit_time: None,
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;

    fn states(items: &[(&str, AgentState)]) -> BTreeMap<String, AgentState> {
        items.iter().map(|(a, s)| ((*a).to_string(), *s)).collect()
    }

    fn holders(ids: &[&str]) -> Vec<String> {
        ids.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn the_worst_stopped_holder_decides_and_restriction_does_not_travel() {
        use AgentState::*;
        let resolve = |own: AgentState, parent: AgentState| {
            resolve_state(
                "child",
                &holders(&["parent", "child"]),
                &states(&[("child", own), ("parent", parent)]),
            )
            .unwrap()
        };
        assert_eq!(resolve(Active, Active), Active);
        assert_eq!(
            resolve(Active, Quarantined),
            Quarantined,
            "suspended through the chain"
        );
        assert_eq!(resolve(Active, Revoked), Revoked);
        assert_eq!(resolve(Quarantined, Revoked), Revoked, "the more severe");
        assert_eq!(resolve(Restricted, Quarantined), Quarantined);
        assert_eq!(
            resolve(Active, Restricted),
            Active,
            "a restricted parent restricts nobody else"
        );
        assert_eq!(resolve(Restricted, Active), Restricted);
    }

    #[test]
    fn an_agent_nobody_read_is_unavailable_never_active() {
        let err = resolve_state("a", &holders(&["a"]), &BTreeMap::new()).unwrap_err();
        assert_eq!(err.class, ErrorClass::Unavailable);
        let err = resolve_state(
            "a",
            &holders(&["boss", "a"]),
            &states(&[("a", AgentState::Active)]),
        )
        .unwrap_err();
        assert_eq!(err.class, ErrorClass::Unavailable, "a missing holder too");
    }
}
