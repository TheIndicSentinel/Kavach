//! In-memory `AgentEvidenceStore` (tests and development; agent routes refuse
//! it at startup, ADR-007). One mutex makes each commit atomic.

use std::collections::{BTreeMap, HashMap};
use std::future::{ready, Future};
use std::sync::Mutex;

use chrono::{DateTime, NaiveDate, Utc};
use kavach_domain::Decision;
use kavach_ports::agent_evidence::{
    complete_payload, finalise, is_allow, seal, AgentDecisionRecord, AgentEvidenceStore,
    ChainEntry, CommitRequest, CommitResult, EvidenceSigner, Outcome, OutcomeRecord,
    RequestBinding, UnknownOutcomeReview, UnresolvedOutcome, GENESIS,
};
use kavach_ports::agent_state::{
    AgentChangeCursor, AgentState, AgentStateChange, AgentStateStore, Recording, StoredAgentChange,
    StoredAgentState,
};
use kavach_ports::chain_record::{
    seal_agent_state, seal_model_invocation, seal_model_outcome, seal_revocation, AgentStateDraft,
    AgentStateRecord, ChainRecord, ModelInvocationDraft, ModelInvocationRecord, ModelOutcomeDraft,
    ModelOutcomeRecord, RevocationDraft, RevocationRecord,
};
use kavach_ports::checkpoint::{
    check_follows, check_storable, Appended, Checkpoint, CheckpointStore, Scope,
    CHAIN_AGENT_DECISIONS,
};
use kavach_ports::outcome_resolution::{
    check_against_outcome, check_form, needs_reconciling, summarise, OutcomeRows, ResolutionRecord,
    ResolutionSummary,
};
use kavach_ports::{PortError, TimeSource};

type RequestKey = (String, String, String);

#[derive(Default)]
struct State {
    heads: HashMap<(String, i32), (i64, String)>,
    records: Vec<AgentDecisionRecord>,
    revocations: Vec<RevocationRecord>,
    requests: HashMap<RequestKey, (usize, RequestBinding)>,
    counters: HashMap<(String, String, NaiveDate), u32>,
    outcomes: HashMap<(String, String), OutcomeRecord>,
    /// Resolutions of unknown outcomes (ADR-017), append-only.
    resolutions: Vec<ResolutionRecord>,
    checkpoints: Vec<Checkpoint>,
    changed_state_records: Vec<AgentStateRecord>,
    model_invocations: Vec<ModelInvocationRecord>,
    model_outcomes: Vec<ModelOutcomeRecord>,
    /// Agent risk states (ADR-013), by `(tenant, agent)`, and the history of
    /// every change. Under the same lock as the chain, so a loosening and its
    /// record are one step.
    agent_states: BTreeMap<(String, String), StoredAgentState>,
    changed_state_history: Vec<StoredAgentChange>,
}

fn in_scope(checkpoint: &Checkpoint, scope: Scope<'_>) -> bool {
    let p = &checkpoint.payload;
    p.tenant_id == scope.tenant_id && p.partition_id == scope.partition_id && p.chain == scope.chain
}

#[derive(Default)]
pub struct MemoryAgentEvidenceStore {
    state: Mutex<State>,
}

fn poisoned<T>(_: T) -> PortError {
    PortError::unavailable("agent evidence lock poisoned")
}

/// Same idempotency key and binding → replay; same key, other content → conflict.
pub(crate) fn classify(
    record: AgentDecisionRecord,
    stored: &RequestBinding,
    requested: &RequestBinding,
) -> CommitResult {
    if stored == requested {
        CommitResult::Replayed(Box::new(record))
    } else {
        CommitResult::Conflict(Box::new(record))
    }
}

fn request_key(request: &CommitRequest) -> RequestKey {
    (
        request.tenant_id.clone(),
        request.draft.actor.agent_id.clone(),
        request.idempotency_key.clone(),
    )
}

impl MemoryAgentEvidenceStore {
    fn commit_sync(
        &self,
        request: CommitRequest,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> Result<CommitResult, PortError> {
        request.validate_idempotency()?;
        let mut state = self.state.lock().map_err(poisoned)?;
        let key = request_key(&request);
        if let Some((index, binding)) = state.requests.get(&key) {
            return Ok(classify(
                state.records[*index].clone(),
                binding,
                &request.binding,
            ));
        }
        let head_key = (request.tenant_id.clone(), request.partition_id);
        let (head_seq, head_hash) = state
            .heads
            .get(&head_key)
            .cloned()
            .unwrap_or((0, GENESIS.to_string()));

        let now = clock.now();
        let (mut decision, mut reason) = finalise(request.draft.pre_commit_decision, &request, now);
        let mut reserved = None;
        if let (true, Some(contact)) = (is_allow(decision), &request.contact) {
            let counter_key = (
                request.tenant_id.clone(),
                request.draft.subject_pseudonym.clone(),
                contact.ist_date,
            );
            let used = state.counters.get(&counter_key).copied().unwrap_or(0);
            if used < contact.max_per_day {
                reserved = Some((counter_key, used + 1));
            } else {
                decision = Decision::Block;
                reason = Some("contact_cap_reached");
            }
        }
        let payload = complete_payload(&request, head_seq + 1, &head_hash, decision, reason, now);
        // Sign before mutating anything: a signing failure leaves no trace.
        let record = seal(payload, signer)?;
        if let Some((counter_key, count)) = reserved {
            state.counters.insert(counter_key, count);
        }
        state
            .heads
            .insert(head_key, (record.payload.seq, record.hash.clone()));
        state.records.push(record.clone());
        let index = state.records.len() - 1;
        state.requests.insert(key, (index, request.binding));
        Ok(CommitResult::Committed(Box::new(record)))
    }

    fn get_by_request_sync(
        &self,
        tenant_id: &str,
        agent_id: &str,
        request_id: &str,
    ) -> Result<Option<AgentDecisionRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .records
            .iter()
            .find(|record| {
                record.payload.tenant_id == tenant_id
                    && record.payload.actor.agent_id == agent_id
                    && record.payload.request_id == request_id
            })
            .cloned())
    }

    fn record_outcome_sync(&self, outcome: OutcomeRecord) -> Result<(), PortError> {
        let mut state = self.state.lock().map_err(poisoned)?;
        let matches = state.records.iter().any(|r| {
            r.payload.tenant_id == outcome.tenant_id
                && r.payload.credential_id.as_deref() == Some(outcome.credential_id.as_str())
                && r.hash == outcome.record_hash
        });
        if !matches {
            return Err(PortError::rejected("no allowed record for this credential"));
        }
        let key = (outcome.tenant_id.clone(), outcome.credential_id.clone());
        if state.outcomes.contains_key(&key) {
            return Err(PortError::rejected("outcome already recorded"));
        }
        state.outcomes.insert(key, outcome);
        Ok(())
    }

    fn record_resolution_sync(&self, resolution: ResolutionRecord) -> Result<bool, PortError> {
        check_form(&resolution)?;
        let mut state = self.state.lock().map_err(poisoned)?;
        let outcome = state.outcomes.get(&(
            resolution.tenant_id.clone(),
            resolution.credential_id.clone(),
        ));
        check_against_outcome(&resolution, outcome)?;
        let repeat = state.resolutions.iter().any(|r| {
            r.tenant_id == resolution.tenant_id
                && r.credential_id == resolution.credential_id
                && r.source == resolution.source
                && r.state == resolution.state
        });
        if repeat {
            return Ok(false);
        }
        state.resolutions.push(resolution);
        Ok(true)
    }

    fn resolutions_sync(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> Result<Vec<ResolutionRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let mut rows: Vec<ResolutionRecord> = state
            .resolutions
            .iter()
            .filter(|r| r.tenant_id == tenant_id && r.credential_id == credential_id)
            .cloned()
            .collect();
        rows.sort_by_key(|r| (r.ts, r.source.as_str(), r.state.as_str()));
        Ok(rows)
    }

    fn unresolved_outcomes_sync(
        &self,
        tenant_id: &str,
        limit: u32,
    ) -> Result<Vec<UnresolvedOutcome>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let mut found: Vec<UnresolvedOutcome> = Vec::new();
        for outcome in state.outcomes.values() {
            if outcome.tenant_id != tenant_id || outcome.outcome != Outcome::Unknown {
                continue;
            }
            let rows: Vec<ResolutionRecord> = state
                .resolutions
                .iter()
                .filter(|r| r.tenant_id == tenant_id && r.credential_id == outcome.credential_id)
                .cloned()
                .collect();
            let action = state
                .records
                .iter()
                .find(|r| {
                    r.payload.tenant_id == tenant_id
                        && r.payload.credential_id.as_deref() == Some(&outcome.credential_id)
                })
                .map(|r| r.payload.action.clone());
            if let (true, Some(action)) = (needs_reconciling(&rows), action) {
                found.push(UnresolvedOutcome {
                    outcome: outcome.clone(),
                    action,
                });
            }
        }
        found.sort_by(|a, b| {
            (a.outcome.ts, &a.outcome.credential_id).cmp(&(b.outcome.ts, &b.outcome.credential_id))
        });
        found.truncate(limit as usize);
        Ok(found)
    }

    fn unknown_outcome_reviews_sync(
        &self,
        tenant_id: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<UnknownOutcomeReview>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let mut found = Vec::new();
        for outcome in state.outcomes.values() {
            if outcome.tenant_id != tenant_id
                || outcome.outcome != Outcome::Unknown
                || after.is_some_and(|cursor| outcome.credential_id.as_str() <= cursor)
            {
                continue;
            }
            let Some(action) = state.records.iter().find_map(|record| {
                (record.payload.tenant_id == tenant_id
                    && record.payload.credential_id.as_deref()
                        == Some(outcome.credential_id.as_str()))
                .then(|| record.payload.action.clone())
            }) else {
                continue;
            };
            let mut resolutions: Vec<_> = state
                .resolutions
                .iter()
                .filter(|row| {
                    row.tenant_id == tenant_id && row.credential_id == outcome.credential_id
                })
                .cloned()
                .collect();
            resolutions.sort_by_key(|r| (r.ts, r.source.as_str(), r.state.as_str()));
            found.push(UnknownOutcomeReview {
                outcome: outcome.clone(),
                action,
                resolutions,
            });
        }
        found.sort_by(|a, b| a.outcome.credential_id.cmp(&b.outcome.credential_id));
        found.truncate(limit as usize);
        Ok(found)
    }

    fn stuck_allows_sync(
        &self,
        tenant_id: &str,
        filter: kavach_ports::agent_evidence::StuckAllowFilter<'_>,
        decided_after: DateTime<Utc>,
        decided_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<AgentDecisionRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let mut found: Vec<AgentDecisionRecord> = state
            .records
            .iter()
            .filter(|r| {
                r.payload.tenant_id == tenant_id
                    && r.is_allow()
                    && r.payload.ts > decided_after
                    && r.payload.ts < decided_before
                    && r.payload.credential_id.is_none() == filter.missing_credential
                    && !(filter.registry_digest.is_some()
                        && r.payload.policy_versions.tools.as_deref() == filter.registry_digest
                        && filter.proposal_actions.contains(&r.payload.action))
                    // An allow with no credential can have no outcome: it is
                    // listed, so that the caller sees it (P1.15).
                    && r.payload.credential_id.as_ref().is_none_or(|c| {
                        !state
                            .outcomes
                            .contains_key(&(tenant_id.to_string(), c.clone()))
                    })
            })
            .cloned()
            .collect();
        found.sort_by_key(|r| r.payload.seq);
        found.truncate(limit as usize);
        Ok(found)
    }

    fn resolution_summary_sync(&self, tenant_id: &str) -> Result<ResolutionSummary, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let per_outcome: OutcomeRows = state
            .outcomes
            .values()
            .filter(|o| o.tenant_id == tenant_id && o.outcome == Outcome::Unknown)
            .map(|o| {
                let rows = state
                    .resolutions
                    .iter()
                    .filter(|r| r.tenant_id == tenant_id && r.credential_id == o.credential_id)
                    .map(|r| (r.state, r.source))
                    .collect();
                (o.ts, rows)
            })
            .collect();
        Ok(summarise(
            per_outcome.iter().map(|(ts, rows)| (*ts, rows.as_slice())),
        ))
    }

    fn outcome_sync(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> Result<Option<OutcomeRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .outcomes
            .get(&(tenant_id.into(), credential_id.into()))
            .cloned())
    }

    fn records_sync(
        &self,
        tenant_id: &str,
        partition_id: i32,
    ) -> Result<Vec<ChainRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        let decisions = state
            .records
            .iter()
            .filter(|r| r.payload.tenant_id == tenant_id && r.payload.partition_id == partition_id)
            .map(|r| (r.payload.seq, ChainRecord::Decision(r.clone())));
        let revocations = state
            .revocations
            .iter()
            .filter(|r| r.payload.tenant_id == tenant_id && r.payload.partition_id == partition_id)
            .map(|r| (r.payload.seq, ChainRecord::Revocation(r.clone())));
        let states = state
            .changed_state_records
            .iter()
            .filter(|r| r.payload.tenant_id == tenant_id && r.payload.partition_id == partition_id)
            .map(|r| (r.payload.seq, ChainRecord::AgentState(r.clone())));
        let model_invocations = state
            .model_invocations
            .iter()
            .filter(|r| r.payload.tenant_id == tenant_id && r.payload.partition_id == partition_id)
            .map(|r| (r.payload.seq, ChainRecord::ModelInvocation(r.clone())));
        let model_outcomes = state
            .model_outcomes
            .iter()
            .filter(|r| r.payload.tenant_id == tenant_id && r.payload.partition_id == partition_id)
            .map(|r| (r.payload.seq, ChainRecord::ModelOutcome(r.clone())));
        let mut all: Vec<(i64, ChainRecord)> = decisions
            .chain(revocations)
            .chain(states)
            .chain(model_invocations)
            .chain(model_outcomes)
            .collect();
        all.sort_by_key(|(seq, _)| *seq);
        Ok(all.into_iter().map(|(_, record)| record).collect())
    }

    fn append_model_invocation_sync(
        &self,
        draft: &ModelInvocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> Result<kavach_ports::agent_evidence::ModelInvocationAppend, PortError> {
        let mut state = self.state.lock().map_err(poisoned)?;
        if let Some(stored) = state.model_invocations.iter().find(|record| {
            record.payload.tenant_id == draft.tenant_id
                && record.payload.actor.agent_id == draft.actor.agent_id
                && record.payload.request_id == draft.request_id
        }) {
            return if draft.matches(stored) {
                Ok(kavach_ports::agent_evidence::ModelInvocationAppend {
                    record: stored.clone(),
                    created: false,
                })
            } else {
                Err(PortError::rejected(
                    "model invocation request id is already bound to other content",
                ))
            };
        }
        let head_key = (draft.tenant_id.clone(), draft.partition_id);
        let (head_seq, head_hash) = state
            .heads
            .get(&head_key)
            .cloned()
            .unwrap_or((0, GENESIS.to_string()));
        let payload = draft.complete(head_seq + 1, &head_hash, signer.key_id(), clock.now());
        let record = seal_model_invocation(payload, signer)?;
        record
            .form()
            .map_err(|error| PortError::invalid(error.to_string()))?;
        state
            .heads
            .insert(head_key, (record.payload.seq, record.hash.clone()));
        state.model_invocations.push(record.clone());
        Ok(kavach_ports::agent_evidence::ModelInvocationAppend {
            record,
            created: true,
        })
    }

    fn append_model_outcome_sync(
        &self,
        draft: &ModelOutcomeDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> Result<ModelOutcomeRecord, PortError> {
        let mut state = self.state.lock().map_err(poisoned)?;
        let invocation = &draft.invocation.payload;
        let stored_invocation = state.model_invocations.iter().find(|record| {
            record.payload.tenant_id == invocation.tenant_id
                && record.payload.actor.agent_id == invocation.actor.agent_id
                && record.payload.request_id == invocation.request_id
        });
        if !stored_invocation.is_some_and(|record| {
            record.hash == draft.invocation.hash && record.payload.record_id == invocation.record_id
        }) {
            return Err(PortError::rejected(
                "model outcome does not reference a stored invocation",
            ));
        }
        if let Some(stored) = state.model_outcomes.iter().find(|record| {
            record.payload.tenant_id == invocation.tenant_id
                && record.payload.agent_id == invocation.actor.agent_id
                && record.payload.request_id == invocation.request_id
        }) {
            return if draft.matches(stored) {
                Ok(stored.clone())
            } else {
                Err(PortError::rejected(
                    "model outcome already exists with different content",
                ))
            };
        }
        let head_key = (invocation.tenant_id.clone(), invocation.partition_id);
        let (head_seq, head_hash) = state
            .heads
            .get(&head_key)
            .cloned()
            .unwrap_or((0, GENESIS.to_string()));
        let payload = draft.complete(head_seq + 1, &head_hash, signer.key_id(), clock.now());
        let record = seal_model_outcome(payload, signer)?;
        record
            .form()
            .map_err(|error| PortError::invalid(error.to_string()))?;
        state
            .heads
            .insert(head_key, (record.payload.seq, record.hash.clone()));
        state.model_outcomes.push(record.clone());
        Ok(record)
    }

    fn append_revocation_sync(
        &self,
        draft: &RevocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> Result<RevocationRecord, PortError> {
        let mut state = self.state.lock().map_err(poisoned)?;
        if let Some(stored) = state.revocations.iter().find(|r| {
            r.payload.tenant_id == draft.tenant_id
                && r.payload.source_system == draft.source_system
                && r.payload.event_id == draft.event_id
        }) {
            return if draft.matches(stored) {
                Ok(stored.clone())
            } else {
                Err(PortError::rejected(
                    "this event's revocation is recorded with different content",
                ))
            };
        }
        let head_key = (draft.tenant_id.clone(), draft.partition_id);
        let (head_seq, head_hash) = state
            .heads
            .get(&head_key)
            .cloned()
            .unwrap_or((0, GENESIS.to_string()));
        let payload = draft.complete(head_seq + 1, &head_hash, signer.key_id(), clock.now());
        let record = seal_revocation(payload, signer)?;
        state
            .heads
            .insert(head_key, (record.payload.seq, record.hash.clone()));
        state.revocations.push(record.clone());
        Ok(record)
    }

    fn revocation_record_sync(
        &self,
        tenant_id: &str,
        source_system: &str,
        event_id: &str,
    ) -> Result<Option<RevocationRecord>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .revocations
            .iter()
            .find(|r| {
                r.payload.tenant_id == tenant_id
                    && r.payload.source_system == source_system
                    && r.payload.event_id == event_id
            })
            .cloned())
    }

    fn contacts_on_sync(
        &self,
        tenant_id: &str,
        subject_pseudonym: &str,
        ist_date: NaiveDate,
    ) -> Result<u32, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .counters
            .get(&(tenant_id.into(), subject_pseudonym.into(), ist_date))
            .copied()
            .unwrap_or(0))
    }
}

impl MemoryAgentEvidenceStore {
    fn head_sync(&self, scope: Scope<'_>) -> Result<Option<(i64, String)>, PortError> {
        if scope.chain != CHAIN_AGENT_DECISIONS {
            return Ok(None);
        }
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .heads
            .get(&(scope.tenant_id.to_string(), scope.partition_id))
            .filter(|(seq, _)| *seq > 0)
            .cloned())
    }

    fn latest_sync(&self, scope: Scope<'_>) -> Result<Option<Checkpoint>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .checkpoints
            .iter()
            .rfind(|c| in_scope(c, scope))
            .cloned())
    }

    fn append_sync(&self, checkpoint: &Checkpoint) -> Result<Appended, PortError> {
        check_storable(checkpoint)?;
        let p = &checkpoint.payload;
        if p.chain != CHAIN_AGENT_DECISIONS {
            return Err(PortError::rejected(
                "agent evidence store accepts only agent decision checkpoints",
            ));
        }
        let mut state = self.state.lock().map_err(poisoned)?;
        let covered = state.records.iter().any(|r| {
            r.payload.tenant_id == p.tenant_id
                && r.payload.partition_id == p.partition_id
                && r.payload.seq == p.seq
                && r.hash == p.head_hash
        }) || state.revocations.iter().any(|r| {
            r.payload.tenant_id == p.tenant_id
                && r.payload.partition_id == p.partition_id
                && r.payload.seq == p.seq
                && r.hash == p.head_hash
        });
        if !covered {
            return Err(PortError::rejected(
                "no record with this seq and hash to checkpoint",
            ));
        }
        let scope = Scope {
            tenant_id: &p.tenant_id,
            partition_id: p.partition_id,
            chain: &p.chain,
        };
        let latest = state.checkpoints.iter().rfind(|c| in_scope(c, scope));
        let result = check_follows(checkpoint, latest)?;
        if result == Appended::Written {
            state.checkpoints.push(checkpoint.clone());
        }
        Ok(result)
    }

    fn list_sync(
        &self,
        scope: Scope<'_>,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<Checkpoint>, PortError> {
        let state = self.state.lock().map_err(poisoned)?;
        Ok(state
            .checkpoints
            .iter()
            .filter(|c| in_scope(c, scope) && c.payload.seq > after_seq)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .cloned()
            .collect())
    }
}

impl CheckpointStore for MemoryAgentEvidenceStore {
    fn head(
        &self,
        scope: Scope<'_>,
    ) -> impl Future<Output = Result<Option<(i64, String)>, PortError>> + Send {
        ready(self.head_sync(scope))
    }

    fn latest(
        &self,
        scope: Scope<'_>,
    ) -> impl Future<Output = Result<Option<Checkpoint>, PortError>> + Send {
        ready(self.latest_sync(scope))
    }

    fn append(
        &self,
        checkpoint: &Checkpoint,
    ) -> impl Future<Output = Result<Appended, PortError>> + Send {
        ready(self.append_sync(checkpoint))
    }

    fn list(
        &self,
        scope: Scope<'_>,
        after_seq: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Checkpoint>, PortError>> + Send {
        ready(self.list_sync(scope, after_seq, limit))
    }
}

impl AgentEvidenceStore for MemoryAgentEvidenceStore {
    fn commit(
        &self,
        request: CommitRequest,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<CommitResult, PortError>> + Send {
        ready(self.commit_sync(request, clock, signer))
    }

    fn get_by_request(
        &self,
        tenant_id: &str,
        agent_id: &str,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<AgentDecisionRecord>, PortError>> + Send {
        ready(self.get_by_request_sync(tenant_id, agent_id, request_id))
    }

    fn record_outcome(
        &self,
        outcome: OutcomeRecord,
    ) -> impl Future<Output = Result<(), PortError>> + Send {
        ready(self.record_outcome_sync(outcome))
    }

    fn outcome(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> impl Future<Output = Result<Option<OutcomeRecord>, PortError>> + Send {
        ready(self.outcome_sync(tenant_id, credential_id))
    }

    fn record_resolution(
        &self,
        resolution: ResolutionRecord,
    ) -> impl Future<Output = Result<bool, PortError>> + Send {
        ready(self.record_resolution_sync(resolution))
    }

    fn resolutions(
        &self,
        tenant_id: &str,
        credential_id: &str,
    ) -> impl Future<Output = Result<Vec<ResolutionRecord>, PortError>> + Send {
        ready(self.resolutions_sync(tenant_id, credential_id))
    }

    fn stuck_allows(
        &self,
        tenant_id: &str,
        filter: kavach_ports::agent_evidence::StuckAllowFilter<'_>,
        decided_after: DateTime<Utc>,
        decided_before: DateTime<Utc>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<AgentDecisionRecord>, PortError>> + Send {
        ready(self.stuck_allows_sync(tenant_id, filter, decided_after, decided_before, limit))
    }

    fn resolution_summary(
        &self,
        tenant_id: &str,
    ) -> impl Future<Output = Result<ResolutionSummary, PortError>> + Send {
        ready(self.resolution_summary_sync(tenant_id))
    }

    fn unresolved_outcomes(
        &self,
        tenant_id: &str,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<UnresolvedOutcome>, PortError>> + Send {
        ready(self.unresolved_outcomes_sync(tenant_id, limit))
    }

    fn unknown_outcome_reviews(
        &self,
        tenant_id: &str,
        after: Option<&str>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<UnknownOutcomeReview>, PortError>> + Send {
        ready(self.unknown_outcome_reviews_sync(tenant_id, after, limit))
    }

    fn records(
        &self,
        tenant_id: &str,
        partition_id: i32,
    ) -> impl Future<Output = Result<Vec<ChainRecord>, PortError>> + Send {
        ready(self.records_sync(tenant_id, partition_id))
    }

    fn append_model_invocation(
        &self,
        draft: ModelInvocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<kavach_ports::agent_evidence::ModelInvocationAppend, PortError>>
           + Send {
        ready(self.append_model_invocation_sync(&draft, clock, signer))
    }

    fn append_model_outcome(
        &self,
        draft: ModelOutcomeDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<ModelOutcomeRecord, PortError>> + Send {
        ready(self.append_model_outcome_sync(&draft, clock, signer))
    }

    fn append_revocation(
        &self,
        draft: RevocationDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<RevocationRecord, PortError>> + Send {
        ready(self.append_revocation_sync(&draft, clock, signer))
    }

    fn revocation_record(
        &self,
        tenant_id: &str,
        source_system: &str,
        event_id: &str,
    ) -> impl Future<Output = Result<Option<RevocationRecord>, PortError>> + Send {
        ready(self.revocation_record_sync(tenant_id, source_system, event_id))
    }

    fn append_agent_state(
        &self,
        draft: AgentStateDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> impl Future<Output = Result<AgentStateRecord, PortError>> + Send {
        ready(self.state.lock().map_err(poisoned).and_then(|mut guard| {
            Self::append_state_record_locked(&mut guard, &draft, clock, signer)
        }))
    }

    fn agent_state_record(
        &self,
        tenant_id: &str,
        agent_id: &str,
        change_no: i64,
    ) -> impl Future<Output = Result<Option<AgentStateRecord>, PortError>> + Send {
        ready(self.state.lock().map_err(poisoned).map(|guard| {
            guard
                .changed_state_records
                .iter()
                .find(|r| {
                    r.payload.tenant_id == tenant_id
                        && r.payload.agent_id == agent_id
                        && r.payload.change_no == change_no
                })
                .cloned()
        }))
    }

    fn record(
        &self,
        tenant_id: &str,
        record_id: &str,
    ) -> impl Future<Output = Result<Option<AgentDecisionRecord>, PortError>> + Send {
        let found = self.state.lock().map_err(poisoned).map(|state| {
            state
                .records
                .iter()
                .find(|r| r.payload.tenant_id == tenant_id && r.payload.record_id == record_id)
                .cloned()
        });
        ready(found)
    }

    fn contacts_on(
        &self,
        tenant_id: &str,
        subject_pseudonym: &str,
        ist_date: NaiveDate,
    ) -> impl Future<Output = Result<u32, PortError>> + Send {
        ready(self.contacts_on_sync(tenant_id, subject_pseudonym, ist_date))
    }
}

impl MemoryAgentEvidenceStore {
    /// Applies `change` to the states and the history. `Err` changes nothing.
    fn change_locked(
        state: &mut State,
        change: &AgentStateChange,
    ) -> Result<(StoredAgentState, StoredAgentChange), PortError> {
        let key = (change.tenant_id.clone(), change.agent_id.clone());
        let (current, last_no) = state
            .agent_states
            .get(&key)
            .map_or((AgentState::Active, 0), |row| (row.state, row.change_no));
        change.check(current)?;
        let change_no = last_no + 1;
        let row = StoredAgentState {
            tenant_id: change.tenant_id.clone(),
            agent_id: change.agent_id.clone(),
            state: change.to,
            change_no,
            reason_code: change.reason_code,
            note: change.note.clone(),
            changed_by: change.changed_by.clone(),
            approved_by: change.approved_by.clone(),
            change_request_id: change.change_request_id.clone(),
            changed_at: change.at,
        };
        let history = StoredAgentChange {
            tenant_id: change.tenant_id.clone(),
            agent_id: change.agent_id.clone(),
            change_no,
            from_state: current,
            to_state: change.to,
            reason_code: change.reason_code,
            note: change.note.clone(),
            changed_by: change.changed_by.clone(),
            approved_by: change.approved_by.clone(),
            change_request_id: change.change_request_id.clone(),
            changed_at: change.at,
        };
        state.agent_states.insert(key, row.clone());
        state.changed_state_history.push(history.clone());
        Ok((row, history))
    }

    /// Appends the record for `draft` unless one exists (then it must be
    /// this change).
    fn append_state_record_locked(
        state: &mut State,
        draft: &AgentStateDraft,
        clock: &dyn TimeSource,
        signer: &dyn EvidenceSigner,
    ) -> Result<AgentStateRecord, PortError> {
        if let Some(stored) = state.changed_state_records.iter().find(|r| {
            r.payload.tenant_id == draft.tenant_id
                && r.payload.agent_id == draft.agent_id
                && r.payload.change_no == draft.change_no
        }) {
            return if draft.matches(stored) {
                Ok(stored.clone())
            } else {
                Err(PortError::rejected(
                    "this change of the agent's state is recorded with different content",
                ))
            };
        }
        let head_key = (draft.tenant_id.clone(), draft.partition_id);
        let (head_seq, head_hash) = state
            .heads
            .get(&head_key)
            .cloned()
            .unwrap_or((0, GENESIS.to_string()));
        let payload = draft.complete(head_seq + 1, &head_hash, signer.key_id(), clock.now());
        let record = seal_agent_state(payload, signer)?;
        state
            .heads
            .insert(head_key, (record.payload.seq, record.hash.clone()));
        state.changed_state_records.push(record.clone());
        Ok(record)
    }

    fn set_recorded_sync(
        &self,
        change: &AgentStateChange,
        recording: &Recording<'_>,
    ) -> Result<(StoredAgentState, AgentStateRecord), PortError> {
        let mut state = self.state.lock().map_err(poisoned)?;
        // Work on a copy of what can be undone: a record that cannot be
        // written (the signer failed) must leave the state as it was.
        let before = (
            state.agent_states.clone(),
            state.changed_state_history.len(),
            state.heads.clone(),
        );
        let result = (|| {
            let (row, history) = Self::change_locked(&mut state, change)?;
            let draft = AgentStateDraft {
                tenant_id: history.tenant_id,
                partition_id: recording.partition_id,
                agent_id: history.agent_id,
                change_no: history.change_no,
                from_state: history.from_state,
                to_state: history.to_state,
                reason_code: history.reason_code,
                reason_digest: if history.note.is_empty() {
                    None
                } else {
                    (recording.reason_digest)(history.change_no)
                },
                changed_by: history.changed_by,
                approved_by: history.approved_by,
                change_request_id: history.change_request_id,
                changed_at: history.changed_at,
            };
            let record = Self::append_state_record_locked(
                &mut state,
                &draft,
                recording.clock,
                recording.signer,
            )?;
            Ok((row, record))
        })();
        if result.is_err() {
            state.agent_states = before.0;
            state.changed_state_history.truncate(before.1);
            state.heads = before.2;
        }
        result
    }
}

impl AgentStateStore for MemoryAgentEvidenceStore {
    fn states(
        &self,
        tenant_id: &str,
        agent_ids: &[String],
    ) -> impl Future<Output = Result<BTreeMap<String, AgentState>, PortError>> + Send {
        ready(self.state.lock().map_err(poisoned).map(|guard| {
            agent_ids
                .iter()
                .map(|id| {
                    let state = guard
                        .agent_states
                        .get(&(tenant_id.to_string(), id.clone()))
                        .map_or(AgentState::Active, |row| row.state);
                    (id.clone(), state)
                })
                .collect()
        }))
    }

    fn current(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> impl Future<Output = Result<Option<StoredAgentState>, PortError>> + Send {
        ready(self.state.lock().map_err(poisoned).map(|guard| {
            guard
                .agent_states
                .get(&(tenant_id.to_string(), agent_id.to_string()))
                .cloned()
        }))
    }

    fn set(
        &self,
        change: AgentStateChange,
    ) -> impl Future<Output = Result<StoredAgentState, PortError>> + Send {
        ready(
            self.state
                .lock()
                .map_err(poisoned)
                .and_then(|mut guard| Self::change_locked(&mut guard, &change).map(|(row, _)| row)),
        )
    }

    fn set_recorded(
        &self,
        change: AgentStateChange,
        recording: Recording<'_>,
    ) -> impl Future<Output = Result<(StoredAgentState, AgentStateRecord), PortError>> + Send {
        ready(self.set_recorded_sync(&change, &recording))
    }

    fn changes_after(
        &self,
        after: Option<AgentChangeCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<StoredAgentChange>, PortError>> + Send {
        ready(self.state.lock().map_err(poisoned).map(|guard| {
            let mut all: Vec<StoredAgentChange> = guard
                .changed_state_history
                .iter()
                .filter(|c| after.as_ref().is_none_or(|a| c.cursor() > *a))
                .cloned()
                .collect();
            all.sort_by_key(StoredAgentChange::cursor);
            all.truncate(limit as usize);
            all
        }))
    }
}
