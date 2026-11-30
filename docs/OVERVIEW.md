# Kavach: Technical Overview

**Audience:** engineers, technical investors, prospective design partners.
**Describes:** the product as it will be after the [remediation plan](REMEDIATION_PLAN.md) and the [2026-11-27 strategy review](audits/independent-strategy-review-2026-11-27.md) roadmap. Each capability is labelled **Built** (exists in the repo today) or **Planned** (on the roadmap, not yet built).
**Status in one line:** pre-production. The core works end to end against mock providers. There are no production deployments or paying customers yet, and the next 30 days are customer validation, not feature work.

---

## 1. Summary

Kavach is an **authorization and evidence layer for AI agents that take consequential actions on business records**: sending a regulated customer communication, proposing a fee waiver, changing a loan's status.

It answers a question existing agent security does not: **was this agent allowed to perform this exact action, on this specific record, right now, given the live state of the business, and can someone else verify that independently?**

Kavach derives an agent's authority from an **authoritative business event** (for example "loan 123 is 30 days past due"), not from the agent's identity or from what the model says. It checks each proposed action against that authority, the current record state and a deterministic policy. It routes the action to a human where required, binding the approval to the exact parameters. Before anything executes, it issues a **signed, single-use decision receipt**. The system that performs the action verifies the receipt, and auditors can later re-evaluate the decision themselves.

Open source (Apache-2.0), written in Rust, self-hosted.

---

## 2. The problem

### 2.1 What exists today

Agent infrastructure in 2026 handles these layers well, and they are becoming commodity features of the cloud platforms and identity vendors:

| Layer | Question answered | Typical providers |
|---|---|---|
| Agent identity | *Who is this agent?* | Entra Agent ID, AgentCore Identity, Okta, SPIFFE |
| Delegation | *Who is it acting for?* | OAuth token exchange (RFC 8693), Okta's cross-app protocol (XAA) / MCP Enterprise-Managed Authorization |
| Tool access | *May it call this tool?* | AWS AgentCore Policy (Cedar), agentgateway, API gateways |
| Content safety | *Is the prompt or intent malicious?* | Model Armor, guardrails, semantic policy gates |
| Secrets | *Does it hold standing credentials?* | Vault, cloud secret managers, workload-identity brokers |
| Observability | *What happened?* | OpenTelemetry, CloudTrail, SIEM |

### 2.2 What is missing

A collections agent may legitimately hold permission to call the messaging API. That permission alone doesn't establish:

- **which** borrower it may contact, and **why**;
- whether that borrower has **since repaid or disputed** the loan;
- whether the contact window, channel, template and frequency limits are respected;
- whether a fee waiver it proposes is within its limit or **needs a supervisor**, and whether the supervisor approved **these exact numbers**;
- whether its authority has **expired or been revoked**;
- and, afterwards, whether a lender or auditor can **verify** all of the above without trusting the operator's word.

Cloud platforms provide *hooks* for this (request interceptors, external authorization calls), but every team must build the business meaning, the system-of-record integration, the approval binding and the evidence itself. Kavach is that layer, built once.

### 2.3 Why it matters now (hypotheses under validation)

- AI voice and messaging agents are being deployed in Indian lending collections at scale.
- RBI's recovery-conduct directions, effective 1 Jan 2027, require recording, logging and conduct controls for recovery communications, whether a human or an agent makes them.
- Lenders remain accountable for what their outsourced vendors do. Each vendor deploying agents into a lender faces the same due-diligence question: *"prove your AI stays within its mandate."*

Whether agents will be trusted with **consequential writes** (waivers, settlements, status changes), and when, is the main open question. See §12.

---

## 3. Core concepts

| Concept | Definition | Status |
|---|---|---|
| **System-of-record (SoR) event** | A signed business event from an authoritative system, e.g. `loan.dpd30`, `loan.paid`, `loan.disputed`. Verified for issuer key, freshness (300 s) and replay. | Built |
| **Task Mandate** | A signed, time-bound grant derived *only* from an SoR event. Binds tenant, agent, subject (by capability reference, not PII), purpose, permitted actions with parameter constraints, channels, templates, windows, frequency caps, expiry and delegation limits. Model output can never create or widen a mandate. | Built (format ADR-004). Planned: RAR-compatible wire format |
| **Action** | A typed tool call proposed by the agent, validated against a signed tool registry. | Built |
| **Action hash** | Canonical hash over action, parameters, mandate, agent, tenant, resource and registry version. Planned: also the SoR **record version**. | Built / Planned |
| **Decision** | `PASS`, `BLOCK` or `HUMAN_REVIEW`, from Cedar policy evaluated over **server-derived context** (trusted time, counters, mandate state, agent state, revocation, record state). | Built (AUTHZ-01 fix in progress) |
| **Approval (release)** | A human approval bound to the action hash, single-use and time-limited. After release, policy is **re-evaluated**; the approval never overrides policy. | Built; re-evaluation is the AUTHZ-01 fix |
| **Decision receipt** | The signed authorization artifact committed **before** execution. Single-use, short-lived (≤15 s), bound to the action hash. | Built as a JWS-in-JWE credential. Planned: standard envelope and resource-server verifier |
| **Evidence chain** | Append-only, hash-chained, signed decision records with periodic signed checkpoints, partitioned per tenant. | Built, including manual off-host checkpoint export and verification against a kept checkpoint. Planned: automated anchoring to customer WORM storage |
| **Outcome** | A signed record of what happened at execution: `delivered`, `refused` or `unknown`. Unknown outcomes are reconciled by separate signed resolutions and never rewritten. | Built (ADR-017) |
| **Revocation** | SoR events (`paid`, `disputed`, consent withdrawn) or operators revoke a mandate and its delegated children. Agent-level restrict, quarantine and kill switch, with two-person reinstatement. | Built (ADR-012, ADR-013) |

---

## 4. How a request flows

```
 SoR (LMS)          Kavach                                 Agent              Executor (SoR API / provider adapter)
    │                  │                                     │                         │
    │ signed event ───▶│ verify issuer, freshness, replay    │                         │
    │ loan.dpd30       │ issue Task Mandate (signed) ───────▶│ task + mandate id       │
    │                  │                                     │                         │
    │                  │◀──────────── propose action ────────│ (typed tool call)       │
    │                  │ 1 authenticate agent; registry check│                         │
    │                  │ 2 mandate chain valid, not revoked  │                         │
    │◀─ live check ────│ 3 [Planned] live record state for   │                         │
    │   (high-risk) ──▶│   high-risk actions; record version │                         │
    │                  │ 4 Cedar over server-derived context │                         │
    │                  │   → PASS / BLOCK / HUMAN_REVIEW     │                         │
    │                  │ 5 HUMAN_REVIEW → approver sees exact│                         │
    │                  │   action; release bound to its hash;│                         │
    │                  │   Cedar re-evaluated                │                         │
    │                  │ 6 COMMIT signed decision record     │                         │
    │                  │ 7 re-check revocation + agent state │                         │
    │                  │ 8 issue single-use receipt ────────────────────────────────▶ │ 9 verify receipt:
    │                  │                                     │                         │   signature, hash ==
    │                  │                                     │                         │   request, unused,
    │                  │                                     │                         │   unexpired → execute
    │                  │◀──────────────────────── signed outcome (delivered/refused/unknown)
    │ loan.paid ──────▶│ revoke mandate tree (stops future actions)                    │
```

Properties of this flow:

- **Fail closed.** If the policy engine, database, clock source or evidence write is unavailable, the decision is `BLOCK`.
- **Commit before execute.** No receipt exists without a committed, signed decision record.
- **No authority from the model.** The agent supplies references and registered parameter values, never raw destinations, credentials or provider fields.
- **Forward once.** Each receipt is executed at most once. An unknown outcome is never retried automatically; it is reconciled by status query or attestation.

---

## 5. Architecture

### 5.1 Target deployment: a decision service plus a verifier, not a gateway

```
┌──────────────── Customer / vendor environment (any cloud or on-prem) ────────────────┐
│                                                                                       │
│  Agent runtime (AgentCore, Foundry, Vertex, LangGraph, custom)                        │
│      │ tool call (MCP or HTTP)                                                        │
│      ▼                                                                                │
│  Tool adapter / MCP server ── kavach SDK or MCP middleware  [Planned]                 │
│      │                    or existing gateway via ext_authz / interceptor [Planned]   │
│      ▼                                                                                │
│  ┌──────────────── Kavach decision service ─────────────────┐   ┌──────────────────┐ │
│  │ SoR event intake · mandate service · Cedar policy engine  │◀─▶│ PostgreSQL       │ │
│  │ live-state connector [P] · approvals · receipt issuer     │   └──────────────────┘ │
│  │ evidence chain + checkpoints · revocation · agent state   │──▶ KMS / Vault / HSM   │
│  └───────────────┬───────────────────────────┬───────────────┘   (signing keys)       │
│                  │ receipt                   │ OTel / SIEM export                     │
│                  ▼                           ▼                                        │
│  System of record API ── kavach-verify [P]    Existing observability                  │
│  (LMS, servicing, payments)                                                           │
│  Third-party provider (SMS, WhatsApp) ◀── Kavach execution adapter (Built: gateway)   │
│                                                                                       │
│  Off-host checkpoint store (customer WORM / object lock) [Planned]                    │
└───────────────────────────────────────────────────────────────────────────────────────┘
                     ▲
                     │ offline verification: receipts + outcomes + checkpoints + policy bundle
              Lender / auditor (Python and Rust verifiers, Built)
```

### 5.2 Integration modes

| Mode | Where enforcement happens | When to use | Status |
|---|---|---|---|
| **Embedded SDK / MCP middleware** | In the vendor's tool adapter, before the handler runs | The vendor owns the tool or MCP server | Planned |
| **External authorization** | An existing gateway (Envoy `ext_authz`, AgentCore interceptor, agentgateway) calls Kavach | The customer already runs a gateway | Planned, only on partner demand |
| **Resource-server verifier** | The system of record rejects any write without a valid receipt | Strongest; the vendor or lender controls the SoR API | Planned (core of MVP) |
| **Execution adapter** | Kavach holds the provider token and forwards once | Third-party destinations that cannot verify receipts (SMS, WhatsApp) | Built (reference gateway; real-provider wiring pending) |

### 5.3 Component map (repository)

| Area | Crates | Notes |
|---|---|---|
| Domain and ports | `kavach-domain`, `kavach-ports`, `kavach-ports-testkit` | I/O-free types; ports-and-adapters (ADR-006) with contract suites |
| Mandates | `kavach-mandate`, `kavach-jws` | Issuance, delegation, revocation; signed format |
| Authorization | `kavach-authz`, `kavach-policy`, `kavach-cedar-analysis` | Cedar engine; policy packs; formal analysis with cvc5 |
| Data plane | `kavach-dataplane`, `kavach-credential` | Authorize, approve, commit, issue, forward-once |
| Evidence | `kavach-evidence`, `kavach-evidence-cli`, `conformance/kavach_verify.py` | Chains, checkpoints, export; **two independent verifiers (Rust and Python)** that must agree |
| Keys | `kavach-keys`, `kavach-keys-pkcs11` | Key port; PKCS#11/HSM adapter |
| Storage | `kavach-storage` | PostgreSQL, tracked migrations, tenant partitioning |
| API and auth | `kavach-api`, `kavach-auth` | HTTP API (OpenAPI), operator auth, roles (ADR-019) |
| Verification tooling | `kavach-attacks`, `kavach-sim`, `kavach-bench`, `fuzz/` | Attack catalogue, simulator, benchmarks, fuzzing |
| Console | `console/` (React) | To be reduced to mandates, approvals and evidence lookup |

The strategy review sets components outside the product scope aside: the model proxy, Credit Decision Governance and generic monitoring are removed or separated, and task-taint is deferred. The shipped product is expected to be a small fraction of the current codebase.

---

## 6. Security model

### 6.1 Guarantees (under the stated assumptions)

1. **No action without authority.** Every executed action traces to a committed `PASS` derived from a valid, unrevoked mandate that an authenticated SoR event created.
2. **Approval cannot be laundered.** A human approval applies only to the exact action hash it was given for, once, before expiry, and only if policy still permits the action with that approval (AUTHZ-01 fix).
3. **Evidence precedes execution.** The signed decision is committed before the receipt exists.
4. **Revocation stops future actions.** A `paid` or `disputed` event revokes the mandate tree; later requests are blocked.
5. **Tamper evidence.** Chain and checkpoint signatures detect rewriting after the fact. Comparing against a checkpoint kept off-host (manual today, automated anchoring Planned) extends this to a database administrator.
6. **Deterministic re-evaluation** (Partly built). Every decision record already carries a digest of the Cedar schema and policies, the tool registry and the build. Planned: record the full authorization inputs (or their hashes) and ship a re-evaluation command, so a third party can re-run the decision and detect a wrong `PASS`.

### 6.2 Assumptions it depends on

- The executor verifies receipts, **or** the agent has no other route or credential to the destination (network isolation, no standing secrets).
- SoR events are authentic and delivered. Planned: a live state check for high-risk actions limits the damage from a lost revocation event.
- Signing keys are protected (KMS, Vault or HSM) and the decision service code is correct.

### 6.3 Threat models

| Threat | Covered? |
|---|---|
| **Agent off-mandate**: prompt injection, model error, compromised agent, over-broad tool | **Yes**: the MVP's enforcement claim |
| **Stale authority**: borrower repaid but event lost | Partly today (expiry, revocation events). Planned: live check plus record-version binding |
| **Approver misled**: approves one action, a different one executes | Yes, via the action-hash binding |
| **Operator rewrites history** | Partly: signed chain today, off-host anchoring planned |
| **Vendor untrusted by lender**: vendor runs the service and holds the keys | **Not fully.** Mitigated by policy re-evaluation (planned). Full coverage needs lender co-signing or a lender-side verifier, built only on demand |
| **Agent bypasses Kavach**: other credentials, browser or shell automation | Out of scope unless the executor verifies receipts or the network blocks other routes |

### 6.4 Trust models

The guarantees above hold within one of three trust models (defined in [SECURITY_PROPERTIES.md](SECURITY_PROPERTIES.md#who-is-trusted-three-trust-models)):

- **Vendor-managed:** the vendor runs Kavach and holds every key. Signatures show that the records were not changed after signing, not that the vendor is honest.
- **Customer-verifiable:** as above, plus checkpoints in a bucket the customer controls and the customer's own verifier. A rewritten or truncated chain is detected; a bad action is not stopped.
- **Customer-enforced** (planned): the customer's resource server checks and consumes each receipt before acting, so an action outside authority fails at the customer.

### 6.5 Explicitly not claimed

- Exactly-once business execution. Kavach guarantees at-most-once forwarding; provider idempotency keys are used where supported.
- Proof that the underlying business data was correct.
- Regulatory compliance. Evidence supports compliance work; it does not establish compliance.
- Protection for actions that don't pass through a Kavach-verified path.
- Availability of agent actions while Kavach is down: they stop (fail closed). Human operations through the lender's own systems continue.
- A formal proof of the whole system. The cvc5 proofs cover the Cedar agent policies only; context construction, the database, the receipt lifecycle and the executor are tested, not proven.

The full property list with test references is in [SECURITY_PROPERTIES.md](SECURITY_PROPERTIES.md); the known bypass routes are in [BYPASS_INVENTORY.md](BYPASS_INVENTORY.md).

---

## 7. Third-party verification

Kavach is designed so that the party bearing the risk (the lender or its auditor) can check the party running the agent (the vendor). Four levels of assurance are distinct, and Kavach claims only the first three: **integrity** (records weren't altered), **completeness** (none were dropped), **correctness** (the decision follows from the pinned policy and inputs). The fourth, **business truth** (the inputs themselves were right), depends on the system of record.

1. **Integrity**: verify signatures, hash chain and checkpoints offline with the open-source verifier. Two independent implementations (Rust, Python) must agree.
2. **Completeness**: compare against checkpoints kept off-host where the vendor cannot alter them (manual export built; automated anchoring Planned).
3. **Correctness**: re-run the Cedar policy version pinned in the record (digest already recorded) against inputs pulled from the lender's own records, and confirm the decision matches (re-evaluation Planned). This works because Cedar is deterministic. An AI-model-based "intent gate" cannot be re-checked this way.
4. **Strong mode**: lender co-signature on high-risk receipts (Planned, only if lenders require it).

Receipts carry hashes, not personal data, consistent with data minimisation under India's DPDP Act.

---

## 8. Fit with existing infrastructure

| Capability | Kavach | Uses existing |
|---|---|---|
| Agent identity, SSO | — | Entra, Okta, Keycloak, cloud IAM (OIDC) |
| Agent→app delegation | Consumes tokens | XAA / MCP Enterprise-Managed Authorization, RFC 8693 |
| Tool-level allow/deny | — | AgentCore Policy, gateways |
| **Business-record authority, live state, exact-action approval, receipts, evidence** | **Owns** | — |
| Approval delivery | Binds and verifies | MCP elicitation, CIBA, Slack/Teams, existing workflow tools |
| Secrets and keys | Port interface | Vault/OpenBao, cloud KMS, PKCS#11 HSM |
| Observability | Exports | OpenTelemetry, SIEM |
| Runtime, orchestration | — | Any agent framework |

**Adoption path:** pick one consequential action → register the tool → connect one SoR event → run in **shadow mode** (decide and record, don't block) → compare with existing controls → enforce. The target is **≤2 engineer-weeks** of the customer's time for the first action.

### Standards alignment (Planned)

- Mandate wire format as an **OAuth RAR `authorization_details`** type; follow **AP2** mandate structure for payment-like actions.
- Receipts carried in an IETF **Transaction Tokens**-style envelope instead of a custom format, if the draft matures.
- **Cedar** policies, the same language AWS AgentCore Policy uses, so policy packs can carry over to AWS customers.
- **MCP** server middleware rather than a separate MCP gateway.

---

## 9. Technology

- **Rust** service and libraries; **PostgreSQL** with tracked, additive migrations; **React** operator console.
- **Cedar** for authorization, plus **formal policy analysis** with cvc5: properties such as "escalation only ever wraps a satisfied permit" are proved, and policy mutants must be caught.
- **Ed25519/JWS** signing, JWE for confidential credentials, PKCS#11 for HSMs.
- Verification tooling: attack catalogue, simulator, fuzzing, golden files, cross-language verifier agreement tests.
- **Apache-2.0**, self-hosted, no telemetry by default.

---

## 10. Reference use case: lending collections

| Step | Example |
|---|---|
| SoR event | Loan management system emits signed `loan.dpd30` for loan L |
| Mandate | Agent A may send template T1 or T2 via WhatsApp/SMS to the borrower of L, 08:00–19:00, at most N contacts a day, for 7 days; may *propose* a waiver ≤ ₹X; anything above that needs a supervisor |
| Action 1 | Reminder via T1 → PASS → receipt → adapter sends → outcome `delivered` |
| Action 2 | Waiver proposal above ₹X → HUMAN_REVIEW → supervisor approves exact amount → Cedar re-evaluated → PASS → receipt → servicing system verifies and records the proposal |
| Revocation | `loan.paid` arrives → mandate revoked → the next reminder is BLOCKed |
| Audit | Lender verifies receipts, outcomes and checkpoints offline and re-evaluates sampled decisions |

The same pattern carries over to refunds, claims, procurement and payment holds wherever an agent acts on a record that someone else must trust.

---

## 11. Market and business model

**Initial customer (hypothesis):** vendors deploying AI agents into Indian banks and lenders (collections, loan servicing, lending platforms), preferably those that host or post into the system of record.
**Economic buyer:** the vendor's CTO or founder. Value: faster lender onboarding and due diligence, and one reusable control in place of custom proof per client.
**Verifier and influencer:** the lender's CRO, head of internal audit or risk team.

**Competitive position.** Hyperscalers (AWS AgentCore, Microsoft Agent 365/Entra, Google Agent Gateway), identity vendors (Okta) and funded startups are covering identity, tool access and generic approvals. Kavach does not compete there; it plugs into them. Its differentiation is a narrow set of properties: authority bound to the record's live state, approval bound to the exact action, receipts committed before execution, and third-party re-verification. No technical moat is claimed. Defensibility would come from integration reuse, domain policy packs, verified correctness and trust.

**Open core** ([OPEN_CORE.md](../OPEN_CORE.md)). Every security guarantee and the verifier stay open. Paid offerings would cover operation at scale: fleet management, managed HA, managed key operations, regulatory audit-export packs, support. Whether managed anchoring or attestation for lenders is a paid service is an open owner decision.

---

## 12. Roadmap and validation gates

| Window | Focus | Gate to continue |
|---|---|---|
| **Now–30 days** | Fix AUTHZ-01 (two rules, tests, formal property); land the backlog through CI; feature freeze. 15–20 discovery interviews, mostly agent vendors; 5-day AWS AgentCore bake-off; measure live-SoR-check latency | ≥3 vendors whose agents write to records (now or within 2 quarters) **and** face lender proof demands; AWS does not cover the residual properties cheaply |
| **30–90 days** | MVP: one vendor, one consequential action, one lender. SDK/middleware, receipt verifier, live state check, approval binding, offline re-evaluation, off-host checkpoints. Shadow mode. Scoped external security review | Paid pilot or priced letter of intent; a lender auditor verifies receipts independently |
| **3–6 months** | Enforcement mode for the first action; reconciliation; key rotation; runbooks and restore drill; second vendor or second lender | Reuse demonstrated without bespoke core changes |
| **6–12 months** | More actions per vendor (waiver → settlement → restructuring proposal); language bindings; gateway adapters on demand; domain policy packs | ≥3 paying deployments |
| **12–24 months** | At most one: adjacent vertical with the same vendor→client trust structure, verifier integration for agentic payment mandates (AP2/UPI), or OEM into a platform | Evidence of demand |

**Kill criteria:** no qualifying vendors at day 30, no paid commitment at day 90, or every customer needs bespoke core work. If any of these hits, Kavach stops as a product and remains an open-source reference implementation.

---

## 13. Key risks

| Risk | Mitigation |
|---|---|
| Agents aren't yet trusted with consequential writes | Day-30 discovery gate; start with regulated communications; kill criteria |
| Hyperscaler or identity vendor adds record-state context and signed decision logs | Integrate with them (Cedar portability, ext_authz/interceptor); differentiate on third-party verification and domain packs |
| Consequential writes happen in the lender's system, outside the vendor's control | Start with vendors that host the SoR or own the posting adapter; lender-side verifier only on demand |
| Lender core systems too slow for live checks | Measure first; fallback rule: stale state → block or human review |
| Vendor-held keys limit "independent" verification | Policy re-evaluation; optional lender co-signing; external attestation |
| Low contract values in Indian B2B security | Vendor channel (one integration, many lenders); OEM as an acceptable outcome |
| Solo-founder bandwidth versus enterprise trust requirements | Narrow scope; open-source verifier; scoped external review |

---

## Further reading

[PRD](PRD.md) · [SECURITY_PROPERTIES](SECURITY_PROPERTIES.md) · [BYPASS_INVENTORY](BYPASS_INVENTORY.md) · [REMEDIATION_PLAN](REMEDIATION_PLAN.md) · [Strategy review](audits/independent-strategy-review-2026-11-27.md) · ADRs: [003 authorization](ADR-003-agent-authorization-model.md), [004 mandates](ADR-004-task-mandate-format.md), [005 evidence](ADR-005-evidence-v2.md), [007 network boundary](ADR-007-network-boundary.md), [012 revocation](ADR-012-revocation-by-sor-event.md), [015 provider mode](ADR-015-provider-mode.md), [017 unknown outcomes](ADR-017-unknown-outcome-reconciliation.md)
