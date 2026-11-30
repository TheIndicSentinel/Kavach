# ADR-005: Evidence v2 — Partitioned Chains, Signing, Crypto-Shredding and Tenancy Migration

**Status:** Accepted  
**Date:** 2026-09-29  
**Deciders:** Kavach product/engineering  
**Related:** ADR-001 (fail-closed evidence), ADR-002 (requires a new ADR before changing the evidence chain), ADR-003, ADR-004, ADR-006, [PRD](PRD.md) D9, FR-7, FR-14, NFR-3, NFR-4; PRD open question 5

## Context

The current evidence implementation (Milestones A/B) works for single-tenant Decision Governance but cannot carry the MVP's agent evidence requirements or scale without rework:

- **One global chain.** A singleton row `evidence_chain_meta (id = 1, head_hash)` is locked `FOR UPDATE` on every append (`crates/kavach-storage/src/postgres/evidence.rs:31-139`), serialising all writes.
- **No sequence numbers.** Order comes only from `prev_hash` links plus `created_at`; IDs are random UUIDv4.
- **No signatures or key management** anywhere in the evidence path.
- **Non-canonical hashing.** `hash = SHA-256(prev_hash_hex ‖ serde_json(HashPayload))` (`crates/kavach-evidence/src/canonical.rs`, `chain.rs`) depends on Rust struct field order and chrono's formatting — not a cross-language canonical form.
- **Redaction breaks verification.** Tombstoned/redacted exports blank hashed fields (`tombstone.rs`), so recomputed hashes cannot match.
- **Verify CLI** (`kavach-evidence verify`) only walks from genesis; no segments or checkpoints.
- **Migrations** are embedded SQL split naively on `;` with no tracking table (`postgres/migrate.rs:18-33`).
- **No `tenant_id`** in any table; `tenant_settings` and `runtime_pointers` are singletons.
- **Compatibility tension:** `DECISION_EVENT_COMPAT.md` says consumers ignore unknown fields, but `schemas/decision-event.schema.json` sets `additionalProperties: false` and `schema_version` as a `const`.

Existing partner-pilot consumers depend on the v1 `DecisionEvent` format and its hashes; those must not change.

## Decision

### 1. Tracked migrations

Adopt `sqlx` migrations (MIT/Apache-2.0) with a tracking table. The existing `001`–`004` scripts become the recorded baseline unchanged; all new schema changes are additive, numbered migrations.

### 2. Tenancy

Add `tenant_id TEXT NOT NULL DEFAULT 'default'` to every table. Singleton tables (`evidence_chain_meta`, `runtime_pointers`, `tenant_settings`) are re-keyed by `tenant_id`. The MVP runs one tenant (`default`); no code path assumes a single tenant.

**Implementation progress (2026-11-20):** migrations 044–046 and the credit evidence/retention/admin adapters add tenant attribution to `decision_events`, chain heads, settings, tombstones and runtime pointers. Migration 046 backfills partition `0` and sequence numbers by walking each tenant's existing hash links, refuses forked/disconnected chains or a mismatched head, and creates one independently locked head per `(tenant_id, partition_id)`. Migration 047 adds the separate `kavach_credit_auditor` read role. `kavach-evidence export-decision-events` reads one tenant/partition snapshot, streams and verifies its complete v1 chain, and writes NDJSON; `kavach-evidence verify --file` verifies that file offline. Checkpoint slice 1 adds the `decision_events` checkpoint scope, extends migration 048 for the shared checkpoint table, grants the credit auditor read access to checkpoint rows, and stores signed checkpoints against exact partition events. The API starts the credit-chain writer both alongside agent surfaces and in Postgres credit-only deployments, using the dedicated checkpoint key, trusted time, configured interval/count policy, separate credit metrics and runtime status; orderly shutdown writes a final credit checkpoint. Credit-only mode requires the checkpoint key through `--checkpoint-keys-dir` or checkpoint-only HSM configuration. Checkpoint off-host export and verification are not built for the credit chain, so its NDJSON export cannot detect a truncated tail (see the 2026-11-30 update below). Existing v1 event hashes and fields remain unchanged; legacy rows and singleton values stay under `default`. M2.1 now has an approved bridge rule and a signed transition-record contract; its v2 signing/verification and parser tests pass (3/3), and the `kavach-ports` library passes Clippy. Migration, shared-head writes, mixed-chain export and full mixed-chain verification are not implemented yet. Live Postgres validation and independent review of migrations 046–048 and the export/writer boundary remain outstanding.

**Update (2026-11-30):** off-host checkpoints are done for the **agent** evidence chain (REMEDIATION_PLAN P1.11): the verifier checks an exported chain against a folder of kept checkpoints (#291), and the export and write-only upload services, the E-4 alert and the CI job follow (#292). Off-host export and verification for the **credit** chain are out of scope under D12 (a): credit decision governance goes behind a default-off cargo feature (P1.13), so the credit chain's kept-checkpoint verification is not planned. The rest of the 2026-11-20 note above stands as written.

**Validation record (2026-11-20):** `cargo check -p kavach-api --all-targets`, the credit-only CLI configuration tests, checkpoint integration tests (3/3), formatting and `git diff --check` passed. The console production build passed. `./scripts/verify.sh` stopped in workspace Clippy on `clippy::new_without_default` for `ChainVerifier` in `crates/kavach-evidence/src/verify.rs`; `git blame` shows this code predates the credit-only slice (commit `3c7a7894`). It was left unchanged because it is outside this planned point. No `KAVACH_TEST_DATABASE_URL` is configured and local Postgres is not listening on port 5432, so live Postgres migration, writer, grant and shutdown validation remains open. Independent second review also remains open; the local checks above are not an independent review.

### 3. Partitioned chains

- New table `evidence_chains (tenant_id, partition_id, head_hash, head_seq)`.
- Evidence records gain `tenant_id`, `partition_id`, `seq` with `UNIQUE (tenant_id, partition_id, seq)`.
- An append locks **only its own partition row**, so partitions append in parallel.
- The existing chain becomes partition `('default', 0)`. `seq` is backfilled by walking `prev_hash` links from genesis. **Existing hashes are never recomputed.**
- The MVP uses one partition; adding partitions is configuration, not code.

### 4. Record kinds on one chain

| Kind | Format | Hash algorithm |
|---|---|---|
| `decision_event` | v1 `DecisionEvent`, unchanged | `v1` — existing struct-order serde payload (partner compatibility) |
| `agent_decision` | Agent Decision Record v1 | `v2` — SHA-256 over a domain-separation prefix `kavach-evidence-v2` ‖ `prev_hash` ‖ RFC 8785 (JCS) canonical payload |
| `governance_event` | Governance Event v1 (§11) | `v2` |
| `evidence_transition` | Signed M2 cutover record, committing to both legacy chain tips (§12 amendment) | `v2` |

Every record carries `kind` and `hash_alg`. Records of all kinds link into the same partition chain through `prev_hash`.

`policy_versions.packs` identifies each pack by `id`, `version` **and `sha256`** (digest of the pack file bytes), so every agent decision is bound to the exact rules that produced it. v1 `decision_event` records keep identifying packs by label only (partner compatibility); an auditor links them to pack bytes through the governance events in §11.

Agent Decision Record v1 fields: `record_id, tenant_id, partition_id, seq, prev_hash, kind, hash_alg, actor, chain[], mandate_id, purpose, consent_refs, action, resource_ref_ct (ciphertext, §7), params_hash, policy_versions {cedar, cel, packs}, signals[], policy_decision, returned_decision, obligations[], approval_ref?, credential_id?, time_sync, ts, hash, sig`.

### 5. Signing and checkpoints

- Each `agent_decision` record is signed individually (Ed25519, key from `KeyProvider`, ADR-006).
- Per-partition **signed checkpoints** are written to `evidence_checkpoints (tenant_id, partition_id, seq, head_hash, ts, sig)` every 1,000 records or 60 seconds, whichever comes first. Checkpoints cover v1 `decision_event` records, which are not individually signed.
- A signed Merkle root over the latest checkpoint of every partition gives a single tenant-wide root. It can optionally be published through the `EvidenceAnchor` port (off by default; PRD D6).

### 6. Two-phase write for critical actions

- **Phase 1 (synchronous):** the minimal, signed Agent Decision Record is appended in the same transaction as the partition head update, **before** any credential is issued (PRD FR-7). If Phase 1 fails, the ADR-001 fail-closed matrix applies (enforce → `BLOCK`).
- **Phase 2 (asynchronous):** enrichment (detector detail, rendered approval view, timings) is stored in `evidence_enrichments (record_id, payload, sig)` — signed and integrity-protected, but not part of the chain.
- **D17 rendered review view (amendment, 2026-11-17):** the exact-action projection needed by a human reviewer is retained outside the signed evidence chain, encrypted with AES-256-GCM, and bound by authenticated associated data to tenant, evidence record id, key id, and the signed action digest. It must contain only fields needed to inspect the action; the action digest is recomputed after decryption before display. Plaintext must never be logged or returned in general evidence APIs. The encryption key must be stable across process restarts, protected as a dedicated secret, and replaceable by an HSM/KMS adapter; ephemeral process keys are prohibited because they strand queued reviews. The snapshot has a bounded lifetime and is deleted after expiry under a separately tracked migration/retention policy. The encryption primitive, owner-managed key loader, ciphertext-only store port, memory adapter, and tenant-scoped Postgres table with expiry-gated deletion are implemented. The gateway persists committed `HUMAN_REVIEW` projections when the key is configured; snapshots expire after 30 minutes. An authenticated, audited reviewer read endpoint verifies the current evidence signature, tenant, action digest and expiry before returning a minimal display projection. Scheduled cleanup and an active/decrypt-only previous-key ring are implemented; multi-replica overlap and retirement steps are in [KEY_RUNBOOK.md](KEY_RUNBOOK.md). The console supports read-only review and explicit step-up initiation; approval credential wiring remains pending.
- Low-risk actions may batch Phase 1 writes asynchronously, per the risk policy.

### 7. Crypto-shredding instead of redaction

- Subject references in agent records are stored as AEAD ciphertext (`resource_ref_ct`) under a per-(tenant, subject) data key.
- Data keys live in `subject_keys`, wrapped by a tenant key-encryption key from `KeyProvider`.
- The record hash covers the ciphertext, so destroying a subject's key makes the reference unreadable while the chain still verifies.
- Erasure destroys the key and appends a tombstone record to the chain.
- **v1 records:** existing redacted exports are documented as "link-verified only" — the verifier checks `prev_hash` links but cannot recompute hashes of redacted rows.

### 8. Retention

Records are never deleted from the middle of a chain. Segments older than the retention period (set per pack; 6 months for recovery records) are archived as a unit ending at a signed checkpoint, and verification of the live chain restarts from that checkpoint.

### 9. Compatibility fix

- **Producer schemas** stay strict for each exact version (`additionalProperties: false`), used to validate what Kavach emits.
- **Consumer schemas** are published separately with `additionalProperties: true`, honouring the "ignore unknown fields" rule in `DECISION_EVENT_COMPAT.md`.
- `DECISION_EVENT_COMPAT.md` is updated to state this split and to document the new `kind`, `hash_alg`, `tenant_id`, `partition_id` and `seq` fields as additive.

### 10. Offline verifier

The verify CLI is extended to:

- verify both kinds and both hash algorithms;
- verify record signatures and checkpoint signatures against a supplied public-key set;
- verify a segment starting from a signed checkpoint (not only from genesis);
- verify the tenant-wide Merkle root;
- run fully offline.

### 11. Governance events on the chain

Pack activation, rollback and model-record changes are appended to the tenant's chain as `governance_event` records (actor, approver, action, pack/model identifiers and digests), signed like agent records. This makes changes to the runtime pointer row tamper-evident: the pointer row in Postgres is a cache of the latest governance event, not an independent source of truth.

### 12. Amendment (H5a-3b): first agent records

The first Agent Decision Records ship ahead of the full evidence v2, with these deliberate deviations until M2:

- **Own chain.** Agent records chain in `agent_decisions` with a head per `(tenant, partition)` in `agent_evidence_chains`. They are **not** linked into the v1 `decision_events` chain, so there is no single tenant chain yet. The merge (one chain, `kind`/`hash_alg` per record) is M2. `kind`, `hash_alg`, `partition_id`, `seq` and the v2 hash already follow §3–§4, so the merge needs no rehashing.
- **Pseudonym instead of ciphertext.** `subject_pseudonym` is an HMAC of the subject reference under a tenant-bound key derived from one 32-byte secret. A second derived key produces `params_mac`, so raw identifiers are never hashed unkeyed (low-entropy values like phone numbers would be reversible).
  - A tenant-wide key **cannot shred one subject**. Destroying it unlinks every subject, and an auditor can only recompute a pseudonym for a known reference.
  - Per-subject crypto-shredding (§7) remains M2.
  - The same pseudonym keys the daily contact counter, so the raw reference is never stored.
  - Rotating the secret changes every pseudonym and resets the day's counters, so rotate only at IST midnight (dual-key rotation is M2).
- **Signatures.**
  - Each record is signed with a dedicated evidence key over `kavach-agent-evidence-sig-v1:` ‖ hash. `key_id` is inside the hashed payload.
  - The evidence key signs nothing else, and is held in memory, not read from disk per record.
- **One commit transaction (phase 1):** lock the partition head, then (allow only, lock order head → counter) re-check trusted time against `send_by` and reserve a contact slot, then build, sign, append and advance the head.
  - A lost cap race or a passed deadline becomes `BLOCK` (`contact_cap_reached`, `window_closed`, `trusted_time_unavailable`) before the record is built. The record shows `pre_commit_decision` and the final decision.
  - A converted allow carries no `credential_id`.
  - The `credential_id` (`jti`) is allocated before the commit and recorded with the allow.
- **Idempotency.** `(tenant, agent, mode, request_id)` is unique and bound to the action, `params_mac`, subject pseudonym and mandate. A retry returns the stored record; other content under the same id is a conflict.
- **Pre-checks are not on the chain.** They authorise nothing and would let an agent load the partition lock; they are counted in metrics only. Denied commit attempts are recorded.
- **Outcomes** are signed rows in `agent_outcomes`, linked by `credential_id` and record hash, written once and off-chain:
  - `delivered`; `refused` (the provider refused: provably not delivered); `failed` (the connection failed before anything was sent); `not_executed` (allowed, but nothing was sent: resolver or broker failure, or `send_by` passed before forwarding); `unknown` (sent, result not known: timeout or loss after sending, 408, 5xx, a `jti` conflict; never retried).
  - Each carries a **reason code** (`[a-z0-9_]{1,64}`, e.g. `provider_409`, `timeout_after_send`, `send_by_passed`), signed under `kavach-agent-outcome-sig-v2:`. Rows written before H5b have no reason and verify under v1; a v1 row cannot gain a reason without failing verification.
  - The verifier reports two lists: *outcome missing* (an allow past its credential lifetime with no outcome, e.g. a crash between commit and forward) and *outcome unknown* (recorded `unknown`). An outcome whose signature does not verify is not a list entry but a **failure**, in the library verifier and in `verify-bundle` alike (§13): it is evidence of tampering, not a gap. A deleted outcome row shows up as missing. Reconciliation of missing and unknown outcomes against provider records is a P1 follow-up.
  - **Forward-once ownership:** only the call that created a record (`Committed`, `Decided::created()`) may forward; replays, including concurrent duplicates, never do.
- **Verification limits.** Without an out-of-band head (`expected_head`), truncating the chain tail is undetectable. Someone holding both the database and the evidence key can rewrite history until signed checkpoints are kept off-host (§13) or anchored (§5).
- **Throughput.** One partition serialises every agent commit; this is the NFR-2 ceiling of the MVP configuration, and adding partitions is configuration.

**M2.1 amendment — preserve both legacy histories:** the credit `decision_events` history remains the canonical chain prefix because partner compatibility and its existing v1 hashes must be preserved. At a quiesced cutover, the migration verifies both complete legacy histories and records their `(seq, hash)` tips. It appends one signed `evidence_transition` after the credit tip; the transition's `prev_hash` is the credit tip and its signed payload repeats that exact credit tip plus the legacy agent tip. No existing record is rewritten or rehashed. The old agent branch is retained read-only and remains independently verifiable through the tip committed by the transition. All new credit and agent records then allocate from the same tenant/partition head and append after the transition. A mixed-chain verifier must validate the credit v1 prefix, the signed transition, the legacy agent branch through the committed tip, and the unified post-cutover suffix. Cutover refuses incomplete/forked histories, mismatched stored heads, or a transition whose referenced tips do not match the verified inputs. The transition is a distinct record kind so it cannot be mistaken for a credit decision or agent decision.

### 13. Amendment (E1): checkpoints, export and the offline verifier

This replaces the outline in §5 and §10 for the agent chain. Delivery is in steps (E1–E5); the status of each is in [EVIDENCE_BUNDLE.md](EVIDENCE_BUNDLE.md).

- **What a checkpoint is worth.** A checkpoint is written by the same deployment that writes the records. On its own it proves nothing against someone who holds both the database and the keys. It becomes useful only once a copy has left the system: a verifier given a checkpoint the operator kept detects a chain that was cut short or rewritten below it. **Operators must copy checkpoints off-host on a schedule.** External anchoring (the `EvidenceAnchor` port) stays a later item.
- **Scope.** The agent chain (`agent_decisions`) only. The v1 `decision_events` chain gets checkpoints in a separate change.
- **Format (v1).** A checkpoint states `kind`, `version`, `tenant_id`, `partition_id`, `chain`, `seq`, `head_hash`, `prev_checkpoint_hash`, `key_id`, `time_sync` and `ts` (trusted time, microseconds).
  - `hash` = SHA-256 over `kavach-evidence-checkpoint-v1` ‖ RFC 8785 (JCS) payload.
  - `sig` = Ed25519 over `kavach-evidence-checkpoint-v1:` ‖ `hash`.
  - Checkpoints link through `prev_checkpoint_hash` (all zeros for the first), so one cannot be dropped from the middle unnoticed.
  - This is the same style as records. The transparency-log checkpoint format was not used, because this chain is a hash chain, not a Merkle tree.
  - The format carries a version from the first release; a verifier refuses versions it does not know.
- **Key.** A dedicated checkpoint key, separate from the evidence key, which signs nothing else. It signs rarely, so it can later sit in a KMS or HSM.
  - It is mandatory: when the agent data plane is on, startup refuses without it. There is no "off" mode.
  - A `dev-` checkpoint key is accepted only in the development profile (`--insecure-dev`), and the verifier refuses `dev-`-signed checkpoints unless it is told it is verifying a development stack.
- **When.** Every 1,000 records or 60 seconds (configurable, 1–3600), whichever comes first, and only if the head moved. The record count is checked by polling once a second, so it is approximate. On SIGTERM or Ctrl-C the server stops accepting, waits for the calls in flight and writes a final checkpoint (`shutdown.rs`); a killed process (SIGKILL, a crash) writes none, and its records are covered after the next start. The writer reads the head without taking the commit lock; unique keys on (tenant, partition, chain, seq) and on (tenant, partition, chain, previous checkpoint) keep the checkpoints in one line when several replicas write.
- **Trusted time unavailable.** The checkpoint is skipped, counted in a metric and logged. Decisions are not blocked. If records have had no checkpoint for 10 minutes (configurable), an alert is logged and shown in `/v1/runtime` (`checkpoint_lag_seconds`, `checkpoint_stalled`) and the metrics, so a silent gap cannot last; `/health` is unaffected. The writer task is restarted if it exits, and the lag keeps growing while it is not running.
- **Tenant-wide Merkle root (§5).** Deferred: the MVP has one partition.
- **Export.** A command-line export reads Postgres through a read-only role (`kavach_auditor`: `SELECT` on the agent evidence tables only), in one snapshot, into a versioned bundle (records, outcomes, checkpoints, signed manifest). No API endpoint is added. A bundle contains no public keys. The export refuses a database role that could change the evidence, and writes a whole bundle or nothing.
- **Manifest signature.** Outcome rows are signed one by one but not as a set, so a deleted outcome cannot be seen from the rows. The manifest is therefore signed by default, with an **export key** that belongs to whoever runs the export and lives with them, not on the API host: it states "this is what the exporter saw". Its key id starts with `export-`; a manifest under any other key id is refused, and the API refuses to start with one of its own keys named `export-…`, so no key does both jobs. An unsigned bundle must be asked for explicitly, and the verifier reports it.
- **Offline verifier.**
  - It takes trusted public keys **only from the operator**, never from the bundle.
  - It verifies a whole chain or a segment that starts after a checkpoint.
  - Given a kept checkpoint, it fails if the chain ends before it (records removed), if the record at that `seq` differs (rewritten), or if the checkpoints supplied cover that point without including it (checkpoint history rewritten).
  - It reports how many records are newer than the last checkpoint.
  - It fails closed. A bundle that verifies but is not fully protected (unsigned, records no checkpoint covers, not compared with a kept checkpoint, allows with no final outcome) is a warning, and a warning is a non-zero exit (`2`) unless `--allow-warnings` is given; a failure is `1`. The report lists what is not protected first.
  - A segment's start is never trusted on its own: a checkpoint at that record, in the bundle or kept by the operator, must name the same hash.
  - It reads the bundle as streams, in constant memory. Outcomes are therefore exported, and required, in the order of their records.
- **Outcome rows.** A deleted outcome row stays undetected for now (§12). Chaining outcomes would add a second per-partition lock on the gateway path; it is done only after a benchmark shows that lock is cheap (E5).

## Consequences

- Appends scale by partition; the global serialisation point is removed.
- Partner-pilot consumers see only additive fields; v1 hashes are untouched.
- The PRD requirement "no raw personal data on the chain" is met by construction for agent records.
- This ADR satisfies ADR-002's requirement for a new ADR before the evidence chain changes.
- Key management becomes a hard dependency: loss of the tenant KEK makes subject references unreadable (by design for erasure; by accident is a disaster-recovery concern for Stage 2 HSM work).
- PRD open question 5 (tenant migration) is resolved here.

## References

- [PRD](PRD.md) D9, FR-7, FR-14, NFR-4; acceptance scenarios 10, 12, 13
- ADR-001 §5 (fail-closed matrix); ADR-002 (evidence chain change requires an ADR)
- `crates/kavach-storage/migrations/001_evidence.sql`, `crates/kavach-storage/src/postgres/evidence.rs`, `crates/kavach-storage/src/postgres/migrate.rs`
- `crates/kavach-evidence/src/{canonical.rs, chain.rs, verify.rs, tombstone.rs}`
- `schemas/decision-event.schema.json`, `docs/DECISION_EVENT_COMPAT.md`
- RFC 8785 (JSON Canonicalization Scheme), RFC 8032 (Ed25519)
