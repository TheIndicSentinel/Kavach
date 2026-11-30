# ADR-003: Agent Authorization Model, Cedar/CEL Split and Trusted Time

**Status:** Accepted  
**Date:** 2026-09-29  
**Deciders:** Kavach product/engineering  
**Related:** ADR-001 (evaluate semantics), ADR-004 (mandates), ADR-005 (evidence), ADR-006 (ports), ADR-007 (network boundary), [PRD](PRD.md) D14, D15, FR-2, NFR-2, NFR-3, NFR-7

## Context

The MVP (see [PRD](PRD.md)) extends Kavach from governing ML decision outputs (`/v1/evaluate`) to authorizing AI-agent actions. Authority for an agent action comes from a Task Mandate (ADR-004), and the decision must be deterministic, explainable and — for the most important properties — provable.

What exists today:

- **Cedar** (`cedar-policy` 4.12.0) is used only for API RBAC in `crates/kavach-auth`: one namespace `Kavach`, one hard-coded resource `Kavach::System::"api"`, `Context::empty()`, and a schema file (`policies/schema.cedarschema`) that is **never loaded or validated**.
- **CEL** (`cel-interpreter` 0.10.0) evaluates pack rules in `crates/kavach-policy/src/engine.rs`; every matching rule contributes its decision and results combine with `Decision::max` (most restrictive wins).
- **Time**: all timestamps are `DateTime<Utc>`; the client-supplied `decision_time` is trusted within ±300 s (`kavach-domain/src/request.rs:48-61`) and used for pack-effective selection. There is no time-zone handling and no clock-sync awareness. This conflicts with PRD D14 ("client/agent timestamps are never trusted").
- The frozen decision enum (`PASS / ALERT / BLOCK / HUMAN_REVIEW`) and shadow/enforce semantics are defined by ADR-001 and must not change.

The PRD requires Cedar analysis to **prove** three properties in CI (no waiver above the ceiling without `HUMAN_REVIEW`; no action on a subject other than the mandate's; no contact outside the permitted window). PRD D15 originally said Cedar answers only allow/deny and CEL maps outcomes; that wording cannot support a Cedar-provable review property. This ADR refines D15 (decision recorded with the product owner, 2026-09-29).

## Decision

### 1. A second request type on the same decision model

Introduce `AuthorizeRequest` for agent actions alongside the existing `EvaluateRequest`. Both return the ADR-001 `Decision` enum. `policy_decision` / `returned_decision` and the shadow/enforce matrix apply unchanged. Governance mode is authoritative from the agent's Passport / tool registration and can never be set by the caller.

`AuthorizeRequest` carries only what the caller can legitimately assert: authenticated agent token (ADR-007), `task_id`, tool/action identifier and raw tool parameters. Everything else — mandate, delegation chain, time, counters, taint, agent state, signals — is derived server-side.

### 2. Two Cedar policy sets

| Policy set | Namespace | Purpose |
|---|---|---|
| Existing | `Kavach` | API RBAC (unchanged in this ADR) |
| New | `Kavach::Agent` | Agent action authorization |

Agent entity types: `Agent`, `Task`, `Mandate`, `Subject`, `Tool`, `Resource`. Actions are derived from each tool registration's action map (e.g. `contact`, `read_fields`, `propose_plan`, `update_status`). The Cedar resource is the typed subject or resource reference the action targets (ADR-004 §7).

### 3. Context is computed server-side only

The Cedar context record contains:

| Field | Source |
|---|---|
| `mandate` projection (subject, purpose, channels, allowed data fields, ceilings, window) | Verified, active mandate (ADR-004) |
| `delegation.depth`, `delegation.chain` | Mandate store |
| `params` (typed, extracted) | Gateway extraction against the tool's parameter schema (ADR-007) |
| `ist_minute_of_day`, `ist_date` | Trusted time (§7–8) |
| `counters` (e.g. contacts today for this subject) | Server-side counters keyed by `ist_date` |
| `task_tainted`, `agent_state` | Risk state (PRD FR-5) |
| `signals` | Detectors (cheap, synchronous) |
| `approval_valid` | True only if an approval exists that is bound to this request's exact `action_hash` (PRD D17) |

No field is copied from the agent's request other than the extracted `params`.

For FR-5 task taint, `task_tainted` is derived from the server-side task-taint store after verifying the full mandate chain and authenticated leaf holder. A child mandate inherits taint from any verified ancestor. The value is supplied for precheck, commit and exact-action release, never accepted from the request, and is included as a bounded signal in signed authorization evidence. Governed model completions taint the mandate task before content is returned. Incoming user/tool content classification and the remaining FR-5 acceptance cases are tracked in [TASK_TAINT_PLAN.md](TASK_TAINT_PLAN.md).

### 4. Schema validation is mandatory

The agent policy set ships with a `.cedarschema`. Kavach runs Cedar's validator in **strict** mode at startup and on every policy activation; startup or activation fails on any validation error. (Retrofitting schema validation to the existing API RBAC set is a follow-up — see Consequences.)

### 5. Outcome mapping (refines PRD D15)

```
Cedar result
  ├── Allow ───────────────────────────────► CEL stage
  ├── Deny, and EVERY determining policy
  │   is annotated @escalate("human_review") ► HUMAN_REVIEW
  └── any other Deny ──────────────────────► BLOCK

CEL stage (only after Allow):
  pack rules may raise the outcome to ALERT / HUMAN_REVIEW / BLOCK
  combined with Decision::max (existing)

Final decision = most restrictive of the above.
Invariant: CEL can never downgrade a Cedar outcome.
```

Escalation rules are expressed as Cedar `forbid` policies that are lifted by a valid, action-bound approval. Illustrative:

```cedar
@id("waiver-ceiling")
@escalate("human_review")
forbid (principal, action == Kavach::Agent::Action::"propose_plan", resource)
when   { context.params.waiver_pct > context.mandate.ceilings.waiver_pct }
unless { context.approval_valid };

@id("subject-binding")
forbid (principal, action, resource)
when { resource != context.mandate.subject };
```

A request that trips both an `@escalate` forbid and an unannotated forbid is `BLOCK`.

### 6. Provable properties in CI

Cedar policy analysis runs in CI and must prove, for the shipped agent policy set:

1. `propose_plan` with `waiver_pct > ceiling` is never `Allow` unless `approval_valid`.
2. Any action whose resource ≠ `context.mandate.subject` is `Deny`.
3. `contact` with `ist_minute_of_day` outside the mandate window is `Deny`.

A separate test proves the §5 invariant: for every CEL rule set in the shipped packs, no input yields an outcome less restrictive than the Cedar outcome.

### 7. Trusted time

Introduce a `TimeSource` port (ADR-006) returning:

```
TrustedNow { utc: DateTime<Utc>, sync: Synced { max_error_ms } | Unsynced | Unknown }
```

- **Linux adapter** reads the kernel clock-sync status (`ntp_adjtime`/`adjtimex`: `STA_UNSYNC` flag and `maxerror`). A fake clock is the test double.
- **Default policy:** critical actions require `Synced` with `max_error_ms ≤ 1000` (configurable). Otherwise they fail closed (`BLOCK`, incident recorded).
- **NTP sources** are chosen by the operator; documentation recommends NIC/NPL servers as referenced in the CERT-In Directions (2022). Kavach itself makes no outbound time calls.
- **Developer profile:** where kernel status is unavailable (e.g. Docker Desktop on macOS), `time.allow_unverified = true` may be set. It is **refused at startup if any agent resource is in enforce mode**, and every evidence record written under it carries `time_sync = "unverified"`.

### 8. Business windows and the evaluate path

- Windows are computed with `chrono-tz` (`Asia/Kolkata`) and passed to Cedar as integers (`ist_minute_of_day`, `ist_date`). No dependency on Cedar's datetime extension.
- Agent-supplied timestamps are ignored entirely.
- **Existing `/v1/evaluate`:** `decision_time` remains accepted, validated (skew check) and recorded for compatibility, but pack-effective selection and any time-based rule evaluation move to trusted server time. This is a documented behaviour change with no schema change (see Consequences).

### 9. Hot path versus asynchronous work

| Synchronous (per request) | Asynchronous |
|---|---|
| Identity (cached JWKS) → Passport (cached) → mandate signature + status (cache invalidated by events) → parameter extraction → cheap detectors → Cedar → CEL → minimal evidence write (critical actions only, ADR-005) → credential issuance | Evidence enrichment, reporting, metrics, analytics, regulatory mapping |

### 10. Reference hardware and benchmarks

Reference hardware for PRD NFR-2: 4 CPU cores, 16 GB RAM, local PostgreSQL 16. `authorize` is benchmarked with `criterion` (in-process p99 < 5 ms); gateway overhead with `oha` (MIT) load tests (p99 < 15 ms including the minimal critical evidence write; 1,000 requests/s single-node baseline). Benchmarks run in CI on every release branch.

*Amended (benchmarks, B2):* the gateway is measured with `kavach-bench` rather than `oha`, because every request needs its own `request_id` and a mandate per subject. CI runs it nightly as a trend only; published figures come from a fixed run on a 4-vCPU / 16 GB VM, recorded with their environment in [PERFORMANCE.md](PERFORMANCE.md). The in-process `authorize` measurement is still to come.

### 11. Implementation notes (M1.5a)

- **Crate.** Agent authorization lives in `kavach-authz`; `kavach-auth` keeps API RBAC only. Schema `policies/agent.cedarschema`, policies `policies/agent.cedar`.
- **One shared context type** (`AuthzContext`) for all actions; absent limits are encoded with `has_*` flags (`has_window`, `has_waiver_ceiling`). A mandate without a waiver ceiling sends every waiver to review.
- **Actions** must be declared in the schema (`read_fields`, `send_reminder`, `place_call`, `propose_plan`, `update_status` for the collections reference workflow). The base permit ties the Cedar action to the mandate's action list, so an unknown or unlisted action is default-denied.
- **Fail closed on policy errors.** Cedar skips a policy that errors during evaluation, which could hide a forbid; any evaluation error therefore yields `BLOCK`.
- **Agent state.** Any state other than `ACTIVE` blocks all actions in the MVP.
- **Load-time checks.** Strict validation against the schema; every policy needs `@id`; `@escalate` must be `"human_review"` and only on `forbid`.
- **CEL refinement** uses `Decision::max` over the Cedar outcome (property-tested: never a downgrade). CEL rules get trusted server time as `now` on both the evaluate path and agent contexts.
- **Formal analysis (M1.5b, implemented).** `crates/kavach-cedar-analysis` (CI-only, never linked into shipped binaries) uses `cedar-policy-symcc` 0.7.0 with cvc5 1.3.1 to prove, for every request environment in the schema: the three §6 properties (as disjointness between the shipped policies and a policy permitting exactly the forbidden requests), and that no shipped policy can raise an evaluation error. It then weakens the policies on purpose (waiver ceiling +500 bps, subject binding removed, window end +60 min) and fails the job unless each weakening is detected, so a mis-stated property cannot pass vacuously. Cedar is pinned to `=4.13.0` because the analysis requires that exact version; the two are upgraded together. cvc5 is the non-GPL static build (BSD-3-Clause), fetched by `scripts/fetch-cvc5.sh` with a pinned SHA-256.

## Consequences

- Agent decisions are explainable (determining policy IDs + CEL rule hits) and the three core safety properties are machine-proven rather than only tested. *Scope (2026-11-30):* the cvc5 proofs cover the Cedar agent policies only; context construction, the database, the receipt lifecycle and the executor are tested, not proven.
- D15 in the PRD is updated to the §5 wording.
- **Follow-ups found during exploration:**
  - ~~Load and validate `schema.cedarschema` for the existing API RBAC policy set~~ — done in M1.2 (compiled-in schema, strict validation).
  - ~~Enforce CEL `max_alloc_bytes` or remove the field~~ — M1.2: not enforceable in `cel-interpreter`; kept as advisory and replaced by load-time pack limits.
  - ~~Add a note to `DECISION_EVENT_COMPAT.md` describing the §8 evaluate-path time change~~ — done in M1.2 (pack selection by server time; trusted `now` in CEL arrives with M1.5).
- Developer experience on macOS requires the explicit `allow_unverified` profile; production deployments must run on hosts with kernel clock-sync status.

## Implementation status (2026-11-18)

The Cedar escalation path returns `HUMAN_REVIEW`; a 35% waiver against the 10% ceiling is recorded with no allow grant, while a within-ceiling request can pass. A committed `HUMAN_REVIEW` record carries a versioned, domain-separated SHA-256 action digest over the tenant, authenticated agent, tool registry, mandate, original request ID, extracted action and typed parameters; canonical parameters remain transient and zeroized, and the optional field is omitted from older records. Encrypted review snapshots are tenant/action bound and short-lived. The mounted step-up, callback, review-read and decision routes require the live session and Cedar permission; explicit approve/reject choices consume a one-use exact-action step-up proof and are audited before insertion. The console shows approval/execution IDs after approval. During agent execution the gateway consumes the durable release; the core rechecks its source review, recomputes the digest and reevaluates current policy. It lifts only a still-matching `HUMAN_REVIEW`, preserves that policy decision in signed evidence, and uses the release's single-use credential ID for broker issuance. Missing or invalid releases remain non-forwardable. Acceptance scenario 6 now verifies committed proposal evidence and encrypted snapshot persistence without provider dispatch; the complete approval-to-agent-call chain remains partial. Independent review remains open for database constraints and failure paths, evidence-key rotation, Keycloak ACR-to-WebAuthn mapping, front-channel PAR/request-object protection and the D17 boundary; see [ACCEPTANCE.md](ACCEPTANCE.md) and [SECOND_REVIEW.md](SECOND_REVIEW.md).

The approved D17 credential handoff carries optional `approval_id` and server-issued `execution_id` on the agent tool-request envelope. Both are validated and preserved during extraction, but excluded from action parameters and exact-action hashing. Evidence retries use `execution_id` as their idempotency key while the signed decision retains the original reviewed request ID and its action hash. A retry for the same execution returns the same signed record; a mismatched binding conflicts. An approved review retains its original HUMAN_REVIEW record ID and action hash; the approval store atomically consumes the approval and appends an immutable release record keyed by tenant and execution ID. The release record also retains the approval's one-use credential ID, and Postgres rejects a release that does not match the consumed approval. Authorization now consumes that release and binds the approved credential ID into the resulting signed allow; envelope IDs alone grant no authority.

The snapshot key loader reads a dedicated 32-byte hex key file and retains its configured key id; `--require-hardening` checks owner-only permissions for the active and previous key files. At API startup, the active key encrypts new snapshots and explicitly configured previous keys are decrypt-only, selected by the authenticated envelope key id; duplicate ids and key material are refused. The key ring is held only in memory and key bytes are zeroized on drop. A ciphertext-only store port has memory and Postgres adapters; the Postgres table is tenant-scoped and permits deletion only after its supplied expiry. The gateway persists committed `HUMAN_REVIEW` projections when the key is configured, with a 30-minute lifetime; retries decrypt and compare rather than overwrite. `GET /auth/human-review/{record_id}` requires a live console session and `approve_human_review`, verifies the signed tenant/action binding and expiry, audits before release, and returns only display fields. Scheduled cleanup and the console reviewer surface are implemented; [KEY_RUNBOOK.md](KEY_RUNBOOK.md) documents two-stage overlap rotation for multi-replica deployments and old-key retirement after the snapshot lifetime.

**Note (2026-11-28, AUTHZ-01, remediation plan P0.2).** The review lift is decided by Cedar, not by the dataplane. Cedar's reasons for a deny list only the satisfied forbids, so "every determining policy is `@escalate`" said nothing about permits: a non-holder, or an action the mandate does not list, could reach `HUMAN_REVIEW` and then pass after one approval. Now the combiner returns `HUMAN_REVIEW` only if the same request with `approval_valid = true` is allowed with no evaluation error (otherwise BLOCK `no_matching_permit`, `forbidden` or `policy_evaluation_error`), and the dataplane lifts a valid release to PASS only if Cedar, asked again with `approval_valid = true`, returns PASS (otherwise BLOCK `release_not_authorised`, and the release credential is not used). The CI cvc5 job proves that an approval lifts the `@escalate` forbids and nothing else, and that no other policy reads `approval_valid`.

## References

- [PRD](PRD.md) D14, D15, D17, FR-2, FR-5, NFR-2, NFR-3, NFR-7
- ADR-001 §1, §3, §5 (decision enum, sync semantics, shadow vs fail-closed)
- `crates/kavach-auth/src/lib.rs`, `crates/kavach-auth/policies/`
- `crates/kavach-policy/src/engine.rs`
- `crates/kavach-domain/src/request.rs` (`check_clock_skew`)
- Cedar policy language and validator documentation
- CERT-In Directions under section 70B(6) of the IT Act (28 April 2022) — clock synchronisation
