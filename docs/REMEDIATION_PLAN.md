# Kavach remediation plan

**Status:** Proposed, 2026-11-24. Nothing here starts until the owner approves the decisions in §2. Approval may come per phase.
**Source:** [docs/audits/application-audit-2026-11-24.md](audits/application-audit-2026-11-24.md). Finding IDs (AUTHZ-01, PROC-01, …) refer to that report's risk register.
**Readers:** the owner, and any engineer or agent implementing an item. Each item says what to change, where, how to test it, and when it is done.
**Relation to the 2026-11-14 roadmap:** this plan does not replace it. §9 maps every item to the existing roadmap IDs. Items the owner put on hold on 2026-11-20 stay on hold here (§1.8).
**Relation to the 2026-11-27 strategy review:** that review's verdict is SIMPLIFY AND VALIDATE: freeze features, fix AUTHZ-01, land the backlog, then 30 days of discovery and an AWS bake-off before a go/stop decision. It leaves Phase 0 unchanged. Decision D11 (§2) sets how its feature freeze applies to Phases 1 and 2; applied as option (a) since 2026-11-27.
**Discovery runs in parallel:** customer discovery (lender and vendor interviews, the AWS bake-off) starts on day 1 and is not gated on any phase of this plan. The reference demo (P1.12) is the engineering deliverable that supports it.
**AWS bake-off method (added 2026-11-27):** compare the same nine P1.12 scenarios, not features. For each, record: can AgentCore Policy (Cedar) and AgentCore Gateway do it natively; how much custom code it took; whether a third party can verify the result without trusting the operator; which standards it uses; how many moving parts it needs to run; cost. Mark every row **executed** (ran on AWS, free tier only, synthetic data, logs kept) or **documentation-based** (read, not run). Spend nothing beyond the free tier without the owner's go. A documentation-based row never counts as a result in the go/stop decision.

---

## 0. Summary

| Phase | Goal | Gate to leave the phase | Rough effort |
|---|---|---|---|
| **P0: Stabilise and land** | CI green; the 186 local commits on `main` in reviewed slices; the three in-branch defects fixed before they reach `main` | `origin/main..HEAD` = 0; all required checks green on `main`; secret scanning on | 1–2 weeks |
| **P1: Foundations** | Secure by default; DB-enforced invariants; bounded failure modes; docs match code; tail truncation detectable; a reference demo | All P1 acceptance checks pass on CI; SECURITY_PROPERTIES re-verified | 2–4 weeks, time-boxed to the 30-day discovery window (§4 order) |
| **P2: Hardening** | Measured performance; observability; drills; attested artifacts; external review | Benchmarks published (labelled), drill record, external report with findings closed | 4–8 weeks, partly on owner holds |
| **P3: Scale** | Trigger-based work only | Each item's trigger fires first | n/a |

**One finding changes the order of work.** The branch introduced three of the defects, and they are not on `main`:

| Defect | Introduced by | Position in the 186 |
|---|---|---|
| Test build fails (`step_up.rs:202`) | `e7903f3` feat: define human-review step-up boundary | #28 |
| AUTHZ-01: HUMAN_REVIEW + release → PASS outside Cedar | `015b72d` feat: consume D17 approval releases | #59 |
| SEC-PROXY: ungoverned `/proxy/{role}/api/chat` | `86818c9` feat(agent): proxy Ollama chat through gateway | #153 |

On `main` today, the combiner can return HUMAN_REVIEW, but nothing lifts it to PASS, so it fails closed. **Fix each defect inside the slice that introduces it, before that slice merges.** That way `main` never carries them. Doing it this way is cheaper than fixing after landing, and the history stays honest.

---

## 1. Working rules (apply to every item)

These restate the owner's standing policies so this plan can be followed on its own. If a rule here conflicts with a later owner instruction, the owner's instruction wins. Raise the conflict; don't work around it.

### 1.1 Branches, commits, PRs
- One logical change per PR, branched from up-to-date `main`. Name branches `area/topic`, e.g. `fix/authz-review-lift`.
- Use Conventional Commit subjects (`feat(scope):`, `fix:`, `test:`, `docs:`, `chore:`, `ci:`). Write them in the imperative, with a body that says *why*. Sign off with `-s`, matching the existing history.
- **Stage explicit paths only.** Never `git add -A` or `git add .`. Read `git diff --cached --stat` before every commit. Never commit `docs/COST_LOG.md`, `.claude/`, `deploy/.env`, `.demo/` or generated files.
- Never force-push or rewrite `main`. Never bypass branch protection or required checks. Merge with merge commits (`gh pr merge --merge`), delete the remote branch on merge, and keep merges in order.
- Before pushing, run `cargo fmt --all`, `cargo clippy --workspace --all-targets --keep-going -- -D warnings` and the affected tests locally. Fix-up commits on a PR should be the exception.

### 1.2 Who approves what
| Action | Needs |
|---|---|
| Push any branch, open a PR, change repo settings, dispatch a workflow | Owner's go. These leave the machine |
| Merge a backend PR | Owner's go **and** green CI |
| Merge a console-only or docs-only PR | Green CI (existing UI-track rule) |
| PR touching keys, credential, dataplane, authz, migrations or signing | Add a row to `docs/SECOND_REVIEW.md` in the same PR |
| Breaking API or evidence-format change | Owner decision first |
| New dependency (Rust or npm) | Owner's yes first; crypto/TLS bumps go on SECOND_REVIEW |

### 1.3 Tests
- **Write a failing test first** for every defect fix. Show it failing, then passing, in the PR description, labelled *local*.
- Run the Postgres suites locally with the owner's Postgres (`KAVACH_TEST_DATABASE_URL=postgres://kavach@127.0.0.1:55433/postgres`). The owner starts the database; agents don't run `initdb` or `pg_ctl`.
- Starter suites and fixtures assert ADR behaviour. When one fails, fix the service, not the test.
- A change to the acceptance suite runs the 20× gate on the PR branch first (`gh workflow run acceptance-gate.yml --ref <branch>`, with the owner's go).

### 1.4 Migrations
- The next number is **052**. Number 028 is intentionally absent; don't fill it.
- Never edit a migration that has reached `main`. Unreleased migrations on the local branch are the one exception, and only with decision D6.
- Add constraints `NOT VALID`, then `VALIDATE` in a later statement. Triggers and grants go in their own migration with a comment that names the invariant.
- Every migration PR updates `docs/MIGRATIONS.md` (lock level, expected duration, rollback note) and goes on SECOND_REVIEW.

### 1.5 Evidence and wording
- Quote CI for anything CI ran. Label your own runs *local*. Never claim a level of evidence above the one reached.
- Don't use "production-grade", "compliant", "provably impossible" or latency claims until the reference-machine run, external review and counsel are done.
- A `docs/SECURITY_PROPERTIES.md` row becomes **Enforced** only after its attack or test ran in CI (link the log). Correct stale rows in the same PR as the change.

### 1.6 Definition of Done (copy into each PR description)
```
- [ ] Failing test first (local output in PR), now passing
- [ ] fmt, clippy --keep-going clean (local); CI green (link)
- [ ] Postgres tests run if storage/dataplane touched (local, then CI)
- [ ] Docs updated: <list>; SECURITY_PROPERTIES / BYPASS_INVENTORY / MIGRATIONS if relevant
- [ ] SECOND_REVIEW row added if keys/credential/dataplane/authz/migrations/signing
- [ ] CHANGELOG line
- [ ] Explicit staging; no stray files
- [ ] Acceptance criteria of the plan item met (quote them)
```

### 1.7 Order and size
Keep PRs under ~1,500 changed lines, except the landing slices in P0.7, which are already-written history. Within a phase, items without a dependency can run in parallel. Use one agent by default, and extra agents only when the work is truly independent.

### 1.8 Owner holds (2026-11-20) that this plan respects
| Hold | Effect here |
|---|---|
| Containerised HA failover acceptance (no Docker locally) | P2.5 waits; the replica gate stays closed |
| Qualifying reference-machine benchmark (free resources only) | P2.2's qualifying run waits; local diagnostics stay labelled non-qualifying |
| Deployment restore drill (needs real backup, off-host checkpoint copy, scratch host) | P2.4's drill waits |

---

## 2. Decisions for the owner

Each decision has a recommended option. The items that depend on it are blocked until it is answered.

| # | Decision | Options | Recommendation | Blocks |
|---|---|---|---|---|
| **D1** | Push a backup of the local branch now? | (a) Push `backup/2026-11-24` (no PR); (b) push only when slicing; (c) local backup only (external disk) | **(a)**. The repo is public, so the backup is public too; make sure nothing in the 186 commits is secret first (P0.6 step 1). If that's unacceptable, choose (c) today and (a) after the scan | P0.6 |
| **D2** | How to land 186 commits | (a) Nine sequential slice PRs with fix-forward commits, merged in order (merge-forward, no history rewrite); (b) rebase or squash into topic PRs; (c) one big PR | **(a)**. It keeps authorship and history and matches the merge-commit policy. Each slice is reviewable (2–5k lines), and each one gets CI | P0.7 |
| **D3** | How to fix AUTHZ-01 | (a) In `kavach-authz`: return HUMAN_REVIEW only if re-evaluating with `approval_valid = true` gives Allow; and in the dataplane, PASS after a release only if Cedar with `approval_valid = true` gives Allow; (b) only the dataplane half; (c) remove escalate forbids | **(a)**. It fixes both halves at the single decision point, and cvc5 can prove it | P0.2 |
| **D4** | `/proxy/{role}/api/chat` | (a) Remove the route; the governed `/v1/models/{role}/invoke` replaces it; (b) keep it behind a new relaxation `UngovernedModelProxy`, refused by `--require-hardening`; (c) keep as is | **(a)**, unless the demo or a partner depends on it, then (b). It never reached `main`, so removing it breaks nothing released | P0.3 |
| **D5** | Hardening by default | (a) `--require-hardening` on by default; dev uses `--allow-relaxed` (and `kavach init` / demo pass it); (b) keep opt-in, but refuse relaxations on non-loopback listeners; (c) as is | **(a + b)**. Defaults decide what a partner runs. This is a breaking CLI change, so it needs a CHANGELOG entry and updates to the demo, DEVELOPING, INSTALL and compose | P1.1 |
| **D6** | Migration 046's quadratic backfill | (a) Rewrite 046 in place before landing (never released; local dev DBs re-init with `kavach init --force`, noted in CHANGELOG); (b) land as is and add 052 to replace the function | **(a)**. A migration that has never been released is cheapest to fix in place; (b) leaves a slow migration in history that every fresh install runs | P0.7 slice S7 (046 lands in S7, not S6; corrected 2026-11-27) |
| **D7** | Retention and erasure claims (DATA-08) | (a) Correct the PRD now; implement crypto-shredding and per-pack retention in P2; (b) correct the PRD and drop the features; (c) implement now | **(a)**. Claims must match code immediately; implementation can follow demand | P1.8, P2.9 |
| **D8** | Branch protection for a solo maintainer | (a) Keep 0 required reviews, document the exception, and require code owners + SECOND_REVIEW rows; (b) 1 required review (needs a second account or person); (c) as is, undocumented | **(a)** now, **(b)** when a second person joins | P2.10 |
| **D9** | Priority against the console and roles track | (a) P0 now, before any more feature work; (b) interleave; (c) after the roles track | **(a)**. P0 unblocks every PR anyway (required checks are red), and the backlog only grows | everything |
| **D10** | Healthcheck semantics | (a) Docker probe uses the agent listener's unauthenticated `/health` (port 8091), expecting 200; (b) operator `/health` expecting 401 or 200, never 5xx; (c) add an unauthenticated `/livez` on the operator listener | **(b)** now (one-line fix, no new endpoint); revisit in P2.3 | P0.9 |
| **D11** *(applied as (a), 2026-11-27)* | How the 2026-11-27 strategy review's feature freeze applies to this plan | (a) P0 and P1 go ahead, except P1.7. P2 waits for the day-30 go/stop decision, except P2.7 and the branch-protection half of P2.10. If the decision is go, the P2.10 external review is narrowed to the review's MVP scope: receipt and verifier, approval flow, authz core. (b) P0 only, and everything else waits for day 30. (c) No change | **(a)**. P0 and P1 fix defects and make the documented claims true. That matters even if the outcome is STOP and the code stays as an open-source reference. Most of P2 (performance, HA, release machinery, erasure for credit packs) only pays off on a go. P1.7 and P2.1 serve the model route and Decision Governance, which the review drops from the product | P1.7, P2.1–P2.6, P2.8, P2.9, P2.10 (external review) |
| **D13** *(approved 2026-11-27: (a); only matters on a go)* | What MVP.3 keeps so a past decision can be re-run, given DPDP data minimisation and P2.9 erasure | (a) Keep the full Cedar request per decision, encrypted under a per-subject key (the P2.9 crypto-shredding design), with its hash in the signed record; erasure makes it unreadable, and re-evaluation then reports `inputs_erased`, never a guess. (b) Keep only hashes. (c) Keep plaintext inputs | **(a)**. (b) can't re-run anything: a digest proves which inputs were used only if the inputs still exist. (c) breaks minimisation. Hashes of low-entropy personal data (phone numbers, loan ids) are themselves personal data: they can be reversed by guessing, so treat them as such and use keyed hashes where a hash is enough | MVP.3, P2.9 design (ADR-020) |
| **D12** *(approved 2026-11-27: (a))* | What happens to components outside the strategy review's MVP scope: Credit Decision Governance (`kavach-evaluate`, `kavach-batch`, the credit evidence chain and its routes), task taint, and the governed model route if D4 keeps it | (a) Put each behind a cargo feature that is off by default; the default build, the default `kavach-api` binary and the pilot compose leave them out; CI still builds and tests `--all-features` so they don't rot; their migrations stay (never edit released history). (b) Delete them from the workspace. (c) Leave as is | **(a)**. Gating is cheaper and reversible; deleting is not, and the credit chain has migrations on `main`. It shrinks the default attack surface, the build, and the area P2.10's external review has to cover. Do it only after P0.7 lands, so the slices aren't disturbed | P1.13; P2.10 review scope |

---

## 3. Phase 0: stabilise and land

**Order:**
1. P0.4 and P0.5, on `main`.
2. P0.6, the backup.
3. P0.7, the slices in order. P0.1, P0.2, P0.3 and P0.8 go into their slices as fix-forward commits.

P0.9 can run in parallel at any time after P0.4.

### P0.4 Unblock CI: bump `url` (SUP-01)
- **Why:** RUSTSEC-2026-0592 fails the required `cargo audit` and `cargo deny` checks on CI. PRs #263 and #264 are blocked.
- **Branch:** `fix/deps-url-advisory` from `main`.
- **How:**
  1. `cargo update -p url` (expect 2.5.9 or later), then `git diff Cargo.lock` and confirm that only `url` (and, if needed, `idna`) moved.
  2. Keep the `RUSTSEC-2023-0071` ignore in `.cargo/audit.toml`, and add a comment saying why. `cargo audit` reads Cargo.lock, which still lists rsa via the optional sqlx-mysql (not compiled: `cargo tree -i rsa -e normal` is empty). The audit report first called this ignore stale; that was wrong and is corrected.
  3. Fix the wrong comment about `rsa` in `deny.toml`.
  4. Refresh the local advisory DB (`cargo audit` with fetch; owner's go, because it contacts GitHub), then run `cargo audit` and `cargo deny check` locally.
- **Tests:** existing suites.
- **Acceptance:** CI `cargo audit` and `cargo deny` green on the PR; #263 and #264 rebased and green.
- **Effort:** S. **Risk:** low. **Review:** dependency policy (read the upstream changelog).

### P0.5 Turn on repository security features (SUP-01)
- **Who:** the owner, in GitHub settings, or `gh api` with the owner's go.
- **How:**
  1. Enable secret scanning, push protection and Dependabot security updates.
  2. Add Dockerfile ecosystems to `.github/dependabot.yml` (separate PR).
- **Acceptance:** `gh api repos/{owner}/{repo} --jq .security_and_analysis` shows the three features `enabled`. The first secret-scanning sweep shows no open alerts, or each alert is triaged.
- **Effort:** S.

### P0.6 Backup the local branch (PROC-01)
- **Needs:** D1.
- **How:**
  1. **Scan before anything leaves the machine.** Run `gitleaks detect --log-opts "refs/remotes/origin/main..HEAD"` if installed. Otherwise run `git log -p refs/remotes/origin/main..HEAD | grep -nE '(BEGIN .*PRIVATE KEY|password=|secret=|token=)'`. Report locations only; never print values.
  2. `git push origin HEAD:refs/heads/backup/2026-11-24` (owner's go). Don't open a PR.
  3. Clean the worktrees: list the 16 extra worktrees, back up any uncommitted diff in the three dirty ones (`Kavach-wt-flake`, `-demo`, `-unreach`) as patch files in the scratchpad, and ask the owner before removing anything.
- **Acceptance:** the backup ref exists on GitHub; the owner has decided on each dirty worktree.
- **Effort:** S.

### P0.7 Land the branch in nine slices (PROC-01)
- **Needs:** D2. P0.4 must be merged, so CI can be green.
- **Method (merge-forward, no rewrite):**
  1. For slice *k*, create `land/sk-<topic>` at the slice's last commit.
  2. For *k* > 1: `git merge origin/main`, which brings in the earlier slices and their fix-forward commits. Resolve conflicts once, in that merge commit.
  3. Add the slice's fix-forward commits (below).
  4. Run the full local check: fmt, clippy, `cargo test --workspace` (what CI runs; add `--features kavach-api/test-support` only from the slice that introduces that feature, since earlier slices refuse it), and Postgres. **The intermediate commits never ran in CI; expect breakage like the `step_up.rs` one.**
  5. Push and open a PR with the template below.
  6. Merge only after CI is green and the owner gives the go. Then start slice *k+1*.

| Slice | Commits (index, last hash) | Content | Migrations | Size | Fix-forward commits in this slice |
|---|---|---|---|---|---|
| S1 `land/s1-console-outcomes-providers` | 1–24, `67cdb4e` | ADR-019 role UI, ADR-017 outcome review and R3b, ADR-015 provider adapter groundwork, OpenBao secret store | none | 81 files, +4.5k | none expected |
| S2 `land/s2-human-review-core` | 25–45, `0e0806e` | Human-review action binding, approvals, step-up | 025, 026 | 58 files, +5.1k | **P0.1** (test build) |
| S3 `land/s3-human-review-release` | 46–68, `e1ae2f3` | D17 snapshots, release, live approval | 027, 029–032 | 74 files, +3.9k | **P0.2** (AUTHZ-01) |
| S4 `land/s4-consent-reference` | 69–87, `1a3306e` | Consent, preferences, reference destinations | 033–038 | 57 files, +4.9k | none expected |
| S5 `land/s5-ha-active-passive` | 88–122, `eb25a45` | Replica convergence, lease, fencing, synthetic DR and perf docs | 039, 040 | 63 files, +3.4k | **P1.4 early part** (supervise the lease task), recommended here because HA lands now |
| S6 `land/s6-tenant-scope` | 123–140, `04fdfaf` | Tenant scoping of audit, incidents, batch, retention, pointers | 041–045 | 77 files, +2.2k | **P0.8** (TEN-01) |
| S7 `land/s7-credit-chain` | 141–151, `269ae77` | Decision-event partitions, auditor role, checkpoints | 046–048 | 53 files, +2.0k | **DATA-06** rewrite of 046 if D6 = (a) |
| S8 `land/s8-model-evidence` | 152–172, `3256ae3` | Model invocation and outcome evidence, governed route | 049, 050 | 55 files, +4.1k | **P0.3** (`/proxy`) |
| S9 `land/s9-task-taint` | 173–186, `ca39a55` | Monotonic task taint, FR-5 | 051 | 26 files, +1.4k | none expected |

Sizes are `git diff --shortstat` between the cut points, measured locally on 2026-11-24. Re-check the cut points before slicing. If a cut commit doesn't build, move the cut to the nearest commit that does and record it in the PR.

**Slice PR description template:**
```
Lands commits <first>..<last> (<n> commits) of the 2026-11-24 backlog. Plan: docs/REMEDIATION_PLAN.md P0.7.
What it adds: <ADRs / FRs>
Migrations: <list> (lock level, duration notes in docs/MIGRATIONS.md)
Fix-forward commits: <list with plan IDs>
Local evidence: fmt / clippy / tests / Postgres tests: <counts>, labelled local
Known gaps carried forward: <links to plan items>
SECOND_REVIEW rows: <added>
```

- **Acceptance:** `git rev-list --count origin/main..<local tip>` = 0. Every slice merged with green required checks. Remove the backup ref (D1) after S9 merges, with the owner's go.
- **Effort:** M overall, mostly review and CI waiting. **Risk:** merge conflicts in `authorize.rs` and `dataplane.rs`; resolve them in merge commits and re-run the full suite.

### P0.1 Fix the test build (in S2)
- **Where:** `crates/kavach-ports-testkit/src/step_up.rs:202`.
- **How:** replace `provider.begin(request).await.unwrap_err().class` with:
  ```rust
  let Err(err) = provider.begin(request).await else {
      panic!("begin must refuse this request");
  };
  assert_eq!(err.class, /* expected */);
  ```
  **Do not** add `Debug` to `StepUpChallenge` (`crates/kavach-ports/src/approval.rs:135`). It is left out on purpose, so challenge material never reaches logs.
  Then grep the testkit for other `unwrap_err()` / `expect_err()` calls on `Result<StepUpChallenge, _>` and fix the same way.
- **Acceptance:** `cargo test -p kavach-ports-testkit` compiles and passes (local, then CI).
- **Effort:** S.

### P0.2 Fix AUTHZ-01: no PASS without a satisfied permit (in S3)
- **Needs:** D3.
- **Problem:**
  - `kavach-authz/src/lib.rs:208-212` returns HUMAN_REVIEW when every satisfied forbid is an escalate forbid, but never checks that a permit was satisfied.
  - `kavach-dataplane/src/authorize.rs:1087` turns HUMAN_REVIEW plus a valid release into PASS, and `:1208` always sends `approval_valid: false`.
  - Result: a non-holder, or an action the mandate doesn't list, can become a signed PASS after one approval.
- **How:**
  1. **Combiner (kavach-authz).** In the `CedarDecision::Deny if … all escalate` arm, re-run `is_authorized` with the same request but `approval_valid = true`. The escalate forbids carry `unless { context.approval_valid }`, so only the permit question remains. Return HUMAN_REVIEW only if that re-run is `Allow` with no errors. Otherwise return `Block` with reason `no_matching_permit`, or `forbidden` if any forbid is determining. Keep it a pure function, and add a doc comment that states the invariant "HUMAN_REVIEW ⇒ a permit is satisfied once approval is granted".
  2. **Lift (kavach-dataplane).** When `released.is_some()`, call the authorizer again with `approval_valid: true` (the same `AuthzRequest`, built once). Set `Decision::Pass` only if that call returns `Pass`. Otherwise return `Block` with a new reason code `release_not_authorised`. Register the code in the reason catalog, and in `docs/openapi.yaml` if reasons are enumerated there.
  3. **Formal property (kavach-cedar-analysis).** Add "if a request is denied only by `@escalate` policies, then the same request with `approval_valid = true` is allowed", so that combiner changes are pinned against policy edits. Add a mutant that drops the holder condition from the permit, and check that cvc5 catches it.
     - *Amended 2026-11-27: state it so cvc5 can check it, and so it accounts for Cedar's semantics.* The analysis compares policy sets over the same requests, so it can't substitute `approval_valid`. State it as two checks the existing harness supports (`check_disjoint_opt`, `main.rs:278-280`): (i) over requests with `context.approval_valid == true`, the shipped set `P` and `P` without the `@escalate` forbids (`P \ E`) allow exactly the same requests; (ii) no policy other than the `unless` clauses of `E` reads `approval_valid`. Together with the existing "no shipped policy can raise an evaluation error" property (`main.rs:290, 377`), this means the step-1 re-run is `Allow` exactly when a permit is satisfied and no non-escalate forbid is. Cedar's default deny (no permit satisfied ⇒ Deny) and forbid-overrides-permit are then covered by (i).
     - **Evaluation errors are already fail-closed:** `kavach-authz/src/lib.rs:199-203` returns BLOCK `policy_evaluation_error` before any arm runs, because Cedar skips an erroring policy and that could hide a forbid. Keep that check before the new re-run, and apply it to the re-run's result too.
     - **Two more mutants:** a permit that reads `approval_valid` (breaks (ii)), and an `@escalate` forbid without its `unless` (breaks (i)).
  4. **Docs.** Correct SECURITY_PROPERTIES rows 56 and 86, citing the new tests. Add an ADR-003 note: the review lift is decided by Cedar, not the dataplane.
- **Tests (write first, see them fail on S3's tip):**

  | Test | Expect |
  |---|---|
  | Non-holder agent, `propose_plan` over the waiver ceiling | BLOCK `no_matching_permit` (not HUMAN_REVIEW) |
  | Holder whose mandate lacks the action, with an escalate condition true | BLOCK |
  | Holder with the action, over the ceiling | HUMAN_REVIEW; after a valid release → PASS |
  | Valid release whose Cedar re-check fails (mandate revoked between review and release) | BLOCK `release_not_authorised` |
  | Unit tests in `kavach-authz` for the combiner | all three arms |
  | Non-holder case (first row) | no approval-queue entry and no `escalated` evidence record, only the BLOCK record |
  | The re-run (step 1) raises an evaluation error (test policy that errors only when `approval_valid` is true) | BLOCK `policy_evaluation_error`, never HUMAN_REVIEW |

- **Why step 1 equals "allowed without the escalate forbids":** `approval_valid` appears only in the `unless` clauses of the two escalate forbids (`policies/agent.cedar:171,181`). If a later policy reads it anywhere else, the two stop being equal. The formal property in step 3 catches that.

- **Acceptance:** all tests above pass on CI; cvc5 job proves the new property and catches the new mutant; the attack catalogue gains an "approval laundering" case that ends in BLOCK.
- **Effort:** S–M. **Review:** SECOND_REVIEW (authz + dataplane).

### P0.3 Remove or gate the ungoverned model proxy (in S8)
- **Needs:** D4.
- **How, option (a), remove:**
  - Delete the `/proxy/{role}/api/chat` route (`dataplane.rs:3007`) and the `model_chat` handler.
  - Delete the matching `docs/openapi.yaml` paths, and the references in `docs/INSTALL.md` and `docs/ADR-007-network-boundary.md`.
  - Move any demo or CLI caller to `/v1/models/{role}/invoke`.
- **How, option (b), gate:**
  - Add `Relaxation::UngovernedModelProxy` to `crates/kavach-api/src/relaxations.rs` and update `ALL`.
  - Mount the route only when it's on, and refuse it under `--require-hardening`.
  - List it in `docs/BYPASS_INVENTORY.md`.
- **Tests:** the route returns 404 in (a). In (b), it returns 404 without the relaxation, the process refuses to start under hardening with it, and the start-up log names the relaxation.
- **Acceptance:** the attack "tainted task calls model through the proxy" ends in a refusal.
- **Effort:** S.

### P0.8 Change requests use the configured tenant (TEN-01, in S6)
- **Where:** `crates/kavach-api/src/state_changes.rs:33` (`const TENANT = "default"`), used at `:362`.
- **How:** delete the constant, use `self.tenant_id()` (`state.rs:688`), and grep `state_changes.rs` for any other `"default"` literal.
- **Tests:** a two-tenant test with `KAVACH_TENANT_ID=t2`: create, approve and reject a change request. Rows are stored as `t2` and visible to `t2` reads. Run it against both memory and Postgres.
- **Acceptance:** the test is green on CI, and an audit row lands in the right tenant.
- **Effort:** S.

### P0.9 Docker build context and healthcheck (SEC-CTX, OPS-HC)
- **Branch:** `fix/docker-context-health` from `main`. Independent of the slices.
- **How:**
  1. Add `.demo/`, `deploy/.env`, `deploy/*.env`, `deploy/pilot-db-tls/`, `deploy/pilot-config/`, `**/*.pem`, `**/*.key` and `target/` to `.dockerignore`. Better still, switch to an allowlist: `*` first, then `!crates/`, `!Cargo.*`, `!rust-toolchain.toml`, `!tools/` and whatever the build needs.
  2. Healthcheck (D10 option b): change the grep to `'^HTTP/1\.[01] (200|401) '`, and update the comment so it says 5xx is unhealthy.
- **Tests:** a CI step (the compose isolation job already builds the image) runs `docker build` and lists the context with a dummy `deploy/.env` present, and fails if it is included. A unit-style check that a 503 makes the healthcheck fail is optional.
- **Acceptance:** the context excludes the secret paths; the container goes unhealthy when the API answers 503.
- **Effort:** S.

**P0 exit:** CI is green on `main` for every required check over 3 consecutive pushes. `origin/main..HEAD` is 0. The three in-branch defects have regression tests on `main`. Secret scanning is on.

*Exit check 2026-11-29:* `origin/main..ca39a55` = 0. Regression tests on `main`: P0.1 `37c37ec`, P0.2 `70ba699` + `0020256`, P0.8 `5d6a312` + `e7d30a8`. Secret scanning and push protection on; 0 open alerts (one resolved 2026-11-24 as used-in-tests). Main CI green on `a37c874`, `39c323e`, `b9a2453`, `dceea28` (4 consecutive); then `f723772` red on a new external advisory (RUSTSEC-2026-0620), fixed by #285 `0817ef7` (main run 46292849952 green). Owner 2026-11-30: the gate is met at `dceea28`. The red run came from a new external advisory, not from our code, and #285 is green. Backup ref `backup/2026-11-24` deleted per D1 after confirming `ca39a55` is an ancestor of `origin/main`.

---

## 4. Phase 1: foundations (before shadow-pilot sign-off)

**Order and time-box (2026-11-27).** Phase 1 runs inside the 30-day discovery window. Work in three bands; when the window closes, unfinished items in band 3 wait for the go/stop decision instead of stretching it.

| Band | Items | Why this band |
|---|---|---|
| 1. Make the security claims true | P1.1 secure defaults, P1.5 DB invariants, P1.6 route authz matrix, P1.8 docs match code, P1.11 off-host checkpoints | Each closes a gap between a documented property and the code. These matter even on a STOP, when the repo stays an open-source reference |
| 2. Bounded failure, and the demo | P1.12 reference demo and conformance command; P1.3 without step 4; P1.4's non-lease tasks; P1.9 CI hygiene | The demo is what discovery shows; timeouts and supervision keep a single-node pilot honest |
| 3. Before a partner installs it | P1.2 migration credential, P1.10 compose hardening, P1.13 if D12 is approved | Only pay off on a real deployment |
| With P2.5 (HA hold) | P1.3 step 4 (dedicated lease connection) | The lease runs only with `--ha-active-passive` (`bin/kavach-api.rs:1092`), so a single-node pilot can't starve it |

**HA ordering (corrected 2026-11-27).** The lease *supervision* in P1.4 stays in slice S5, as §3 says: S5 puts the lease code on `main`, and an unsupervised lease task there is a defect whatever the HA hold. Only P1.3 step 4 waits for P2.5.

**Phase 1 exit has two stages.** *Day-30 exit:* bands 1 and 2 accepted on CI. *Full exit (before any partner install):* band 3 too, plus the existing P1 exit line below. The go/stop decision needs only the day-30 exit.

P1.7 is out (D11). Band 1 items can run in parallel; P1.8 lands last in the band so it describes what the others built.

**Started 2026-11-30 (owner).** Under D11 (a) Phase 1 does not wait for the day-30 decision; only Phase 2 and the MVP list (§5A) do. Order: band 1 = P1.1, P1.5, P1.6, P1.11, then P1.8 last; band 2 = P1.12, P1.3 without step 4, the rest of P1.4, P1.9; band 3 (P1.13 among them) after. Each band 1 item is its own PR: failing test first, merge on green. Task taint's SECOND_REVIEW row stays open: if P1.13 puts task taint behind an off-by-default feature, it leaves P2.10's scope; otherwise the row joins the P2.10 review.

### P1.1 Secure by default (CFG-01); roadmap 1.1 follow-up
- **Needs:** D5.
- **How:**
  1. Make `require_hardening` default to `true` (`crates/kavach-api/src/config.rs:43`, CLI arg in `bin/kavach-api.rs`). Add `--allow-relaxed` (env `KAVACH_ALLOW_RELAXED`); without it, any relaxation in `relaxations.rs` makes startup exit with code 78.
  2. **Loopback rule:** whatever the flags, `InsecureDev`, `AccessControlNone` and `PrincipalHeader` are refused unless every bound listener (`--listen`, `--grpc-listen`, agent and SoR listeners) is loopback.
  3. Change the defaults of `--listen` and `--grpc-listen` from `0.0.0.0` to `127.0.0.1` (`bin/kavach-api.rs:564-568`). Deployments set `0.0.0.0` explicitly in compose.
  4. Update `kavach init`, `scripts/demo.sh`, `deploy/docker-compose*.yml`, `docs/DEVELOPING.md`, `docs/INSTALL.md`, and add a CHANGELOG entry marked **breaking**.
- **Tests:** startup matrix: (no flags, memory stores) → exit 78; with `--allow-relaxed` → starts; `--insecure-dev --listen 0.0.0.0:8080 --allow-relaxed` → exit 78; hardened production-shaped config → starts.
- **Acceptance:** tests green; pilot compose starts hardened; `/v1/runtime` shows `require_hardening: true`.
- **Effort:** S–M.
- **Owner decisions 2026-11-30:** step 2 is narrowed: the loopback rule covers `PrincipalHeader` and `AccessControlNone` only (dev keys and the dev clock on a private network still need `--allow-relaxed`), and in the same change `--insecure-dev` stops accepting `X-Kavach-Principal` when OIDC or mTLS is configured. The pilot's kavach-api terminates TLS: `scripts/pilot-api-tls.sh` (openssl, as `pilot-db-tls.sh`), the compose files pass the certificate, the image healthcheck becomes `kavach-probe` (TLS, no new dependency), and the HA compose acceptance script uses https with the CA. "Pilot compose starts hardened" is shown by the HA compose acceptance job: the stack becomes healthy with no `--allow-relaxed`, and plain HTTP is refused.

### P1.2 Migration credential out of the long-running server (SEC-DBOWN)
- **How:**
  1. Add a `kavach-api migrate` subcommand (one shot: connect with `KAVACH_MIGRATION_DATABASE_URL`, run migrations, exit).
  2. `serve` refuses to start if `KAVACH_MIGRATION_DATABASE_URL` is set while hardened. It checks the schema version and exits 78 with "run `kavach-api migrate`" if behind.
  3. The compose file gets a `migrate` service the API `depends_on` (`condition: service_completed_successfully`). Remove the variable from the API service (`docker-compose.pilot.yml:68`).
- **Tests:** serve with the migration URL under hardening → refuses; serve against an old schema → refuses with that message; migrate then serve → starts.
- **Effort:** S–M.

### P1.3 Database timeouts and bounded background work (REL-03); roadmap 1.2
- **How:**
  1. In `crates/kavach-storage/src/postgres/migrate.rs`, set `PgPoolOptions::acquire_timeout` from a new `--db-acquire-timeout-ms` (default 5000; must be below the request timeout; validated at start).
  2. Set session settings through `PgConnectOptions::options([...])`: `statement_timeout` (default 5 s), `lock_timeout` (2 s), `idle_in_transaction_session_timeout` (10 s). Make each configurable, and override per role for the migrate command (no statement timeout).
  3. Put the gateway's detached outcome or reconcile tasks behind a `tokio::sync::Semaphore` (default 256). Past the limit, the request fails closed with 503 `overloaded` *before* commit.
  4. Give the HA lease renewal a dedicated connection, outside the shared pool, so pool exhaustion can't starve it into self-fencing. *(Waits for P2.5: the lease runs only in HA mode, which is on hold.)*
- **Tests:**
  - Postgres fault test: a `pg_sleep(10)` in a lock-holding transaction → requests fail within the timeout with 503; task count stays ≤ the limit; the lease keeps renewing.
  - Config validation: acquire timeout ≥ request timeout → exit 78.
- **Amended 2026-11-27: one deadline per request, and a failure table.** `validate_request_timeout` (`bin/kavach-api.rs:802`) already checks limits against the listener's request timeout. Add: (a) a request deadline set once at entry and passed down, so the DB acquire, the statement, the signer and the forward share one budget instead of each having its own; nothing starts the commit if the budget left is below the commit's bound; (b) a table in `docs/SECURITY_PROPERTIES.md` of each dependency failure and its result, every row fail-closed: DB down or slow → 503 before commit; signer or HSM down → 503 before commit; trusted time unsynced → BLOCK; provider down after commit → outcome `unknown`, reconciled (ADR-017); crash between commit and forward → reported as missing after the credential's lifetime (`ChainReport.outcome_missing`, `agent_evidence.rs`), never re-sent. Each row cites the test that shows it; rows without a test are written as untested.
- **Acceptance:** the tests above pass on CI; `docs/PERFORMANCE.md` documents the settings; every row of the failure table cites a CI test.
- **Effort:** S–M (+S for the deadline and table). **Review:** SECOND_REVIEW (storage, dataplane).

### P1.4 Supervise background tasks (REL-04)
- **How:**
  1. Replace `let _ha_lease_task = ha_lease_task;` (`bin/kavach-api.rs:1155`), and the same pattern for review-snapshot cleanup and runtime-pointer sync, with a small supervisor. A `JoinSet` whose exit — panic or return — logs at error level, increments `kavach_background_task_exits_total{task}`, and for critical tasks (lease, pointer sync) flips readiness to 503 and starts shutdown.
  2. Make `ha_fence().is_active()` also check a monotonic deadline (last successful renewal plus TTL), so a dead task fences itself even without the supervisor.
- **Tests:** inject a panic into the lease task → `/ready` returns 503 within the TTL, and writes are refused.
- **Band:** the lease parts (step 1 for the lease task, step 2, the lease test) go in slice S5 as §3 says; the rest of the supervisor is band 2.
- **Effort:** S. Do it inside S5 if possible.

### P1.5 DB-enforced invariants (SEC-STATE, DATA-07)
- **Migration 052 `security_state_guards.sql`:**
  - `mandates`: a BEFORE UPDATE trigger refuses `status` moving out of `revoked` / `expired`, and refuses changes to identity columns (`mandate_id`, `tenant_id`, `holder`, `actions`, signature fields). Read the actual column list first.
  - `contact_counters`: a BEFORE UPDATE trigger refuses a lower `count` for the same `(tenant, subject, day)`. Allow DELETE only for rows older than retention, or move the purge to the owner role.
- **Migration 053 `append_only_audit_tables.sql`:** add the existing append-only trigger function (the one evidence tables already use) to `decision_events`, `admin_audit_log`, `evaluate_incidents` and `evidence_tombstones`. Check first that no runtime code updates these tables (grep for `UPDATE <table>`); where one does (for example a tombstone status), allow only that column.
- **Grants:** replace table-wide `UPDATE` with column grants where possible (`GRANT UPDATE (status, updated_at) ON mandates TO kavach_runtime`).
- **Amended 2026-11-27, after reviewing the existing invariants:**
  - *Already enforced in the DB (no change):* approval consumption is one-time and immutable (`029_human_review_release_records.sql:20-45`, column grant at `:106`); one decision per request and per idempotency key (`015:50`, `030:20`); one record per revocation event (`015:56`); one credential id per decision (`010:27`); the contact counter increments with an atomic upsert (`postgres/agent_evidence.rs:361-364`).
  - *Add:* a concurrency test: 64 parallel commits for one subject and day against a cap of N must give exactly N PASS, on Postgres. The upsert is atomic, but nothing tests the cap check under contention.
  - *Add:* a tenant check on foreign keys. Most references carry `tenant_id` (`008:16`, `023:20`, `029:60`, `033:55`), but `role_bindings` references `change_requests (id)` alone (`024:65, :71`). Make those tenant-composite (NOT VALID, then VALIDATE), after checking that `change_requests` has a `(tenant_id, id)` key (P0.8 touches this).
- **Tests (Postgres, connected as `kavach_runtime`):** revive a revoked mandate → exception; lower a counter → exception; update or delete each audit table → exception; normal flows (revoke, increment, retention purge) still pass.
- **Acceptance:** the tests above pass on CI. The SECURITY_PROPERTIES rows for mandate revocation and the contact cap name the triggers.
- **Effort:** S–M. **Review:** SECOND_REVIEW (migrations).

### P1.6 Route-wide authorization matrix test (TEST-01)
- **How:** a test in `crates/kavach-api/tests/` that builds the route list from `docs/openapi.yaml` (reuse the extraction in `tests/openapi.rs:66-74`). For every operation it sends:
  1. no credentials → 401 (except an explicit allowlist: `/auth/login`, `/auth/callback`, agent `/health`, console assets);
  2. a valid principal with no Cedar permission → 403;
  3. where the route is tenant-scoped, a principal of another tenant → 403 or 404.

  Fail if a route exists in the router but not in OpenAPI, or the other way round.
- **Acceptance:** deleting one `authorize_credentials` call in any handler makes the test fail; show this in the PR as a local mutation check.
- **Effort:** S–M.

### P1.7 Model-call timeouts and orphaned invocations (REL-05)
- **How:**
  1. Validate at startup that the model timeout (`model_proxy.rs:16-17`, 180 s) is below the request timeout, or move the model call off the request (202 plus a poll). Recommended: lower the default to 25 s and validate it.
  2. Add model invocations to the ADR-017 reconciler: no outcome after N minutes → record `unknown`, as `MODEL_INVOCATION_EVIDENCE_PROPOSAL.md` already promises.
- **Tests:** a stub model sleeping 35 s → client gets a timeout, the invocation record ends `unknown` after the reconcile interval, and a retry returns the stored reply (`replayed: true`) rather than re-sending.
- **Effort:** S–M.

### P1.8 Make the docs match the code (DATA-08 claims, MAINT-03)
- **Needs:** D7. One docs PR, `docs/align-claims-2026-11`:

| Doc | Change |
|---|---|
| `docs/PRD.md:12, :132` | Crypto-shredding and per-pack retention → "planned (REMEDIATION_PLAN P2.9)" |
| `docs/PRD.md` | Remove the OTel claim, or mark it planned |
| `docs/SECURITY_PROPERTIES.md` rows 56, 63, 86 | Row 63: revocation is enforced by `still_authorised`, not the broker set. Rows 56 and 86: after P0.2 |
| `README.md` | Kill switch done; replica convergence status matches HA_REFERENCE_PLAN |
| `docs/ADR-002` | Remove `kavach-detect` |
| `docs/ADR-006` | Note the ports→policy exception until P3.2 |
| `docs/ADR-018` | Remove the stale statements |
| `docs/ADR-019` | Status → Implemented (backend + console), with commit refs |
| `AGENTS.md` | Add the 7 missing crates |
| `.github/workflows/fuzz.yml`, `acceptance-gate.yml` comments | "nightly" → "weekly" |
| `docs/RELEASING.md` | The repo is public |
| `docs/MODEL_INVOCATION_EVIDENCE_PROPOSAL.md` | `unknown` on timeout, once P1.7 lands; until then "not yet" |
| `docs/SECURITY_PROPERTIES.md` (new section near the top) | **Four assurance levels.** State which ones each evidence property gives: *integrity* (records weren't altered), *completeness* (no records were dropped; needs a kept checkpoint, P1.11), *correctness* (the decision follows from the pinned policy and the inputs; full re-evaluation is MVP.3), *business truth* (the inputs were right). Kavach never claims the fourth: it depends on the lender's system of record |
| `README.md`, `docs/SECURITY_PROPERTIES.md`, `docs/ADR-003`, wherever cvc5 is mentioned | **Formal-verification scope.** One sentence: the cvc5 proofs cover the Cedar agent policies only. Context construction, the database, the receipt lifecycle and the executor are tested, not proven. Don't let "formally proven" read as a claim about the whole system |
| `docs/SECURITY_PROPERTIES.md` (new section), `docs/OVERVIEW.md` §6 | **Three trust models, named.** *Vendor-managed:* the vendor runs Kavach and holds every key; signatures show the records weren't changed after signing, not that the vendor is honest. *Customer-verifiable:* as before, plus checkpoints in a bucket the customer controls (P1.11) and the customer's own verifier; the customer can detect a rewritten or truncated chain, but can't stop a bad action. *Customer-enforced:* the customer's resource server checks each receipt and consumes it before acting (MVP.1, MVP.2), so an action outside authority fails at the customer. Every property row says which model it needs. Never call a signature made with a vendor-held key "independent" |
| `docs/specs/README.md` | **Canonical form, stated once:** RFC 8785 JCS for every signed object, integers only within ±(2^53−1), duplicate member names refused, unknown versions and kinds refused. Cite where each is enforced and tested (see P1.12 conformance command) |
| `docs/SECURITY_PROPERTIES.md` (Not guaranteed), `docs/PARTNER_PILOT.md` | **Availability.** "If Kavach is down, agent actions stop (fail closed); human operations through the lender's own systems do not." That is the honest answer to "single point of failure" |

- **Also:** add a CI docs-freshness check: a script fails if any `crates/*` directory isn't named in `AGENTS.md`, or if an ADR says "Not implemented" while a file it names exists. Keep the script small and deterministic.
- **Effort:** S.

### P1.9 CI hygiene (OPS-SCHED, UX-01, L-14)
- **Scheduled isolation run:** fails 4/4 with `BLOCK contact-window`. Pin the test clock inside the contact window (the stack supports a dev clock in the isolation compose), or set the schedule's cron inside the window. Prefer pinning.
- **PR #262:** fix the axe violation on `/users`, the 375 px layout and the users e2e. Then make the console a11y job a required check (owner setting).
- **`ci.yml`:** add top-level `permissions: contents: read`, `persist-credentials: false` on checkouts, and `npm ci --ignore-scripts` where the build allows it.
- **Acceptance:** scheduled isolation green for 4 consecutive weeks; console a11y required.
- **Effort:** S.

### P1.10 Pilot compose hardening (L-13)
- **How:** in `deploy/docker-compose.pilot.yml`:
  - `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, memory and CPU limits, `tmpfs` for `/tmp`;
  - secrets through Docker secrets (files), not env vars;
  - no `--insecure-dev`; hardening on (follows P1.1).
- **Tests:** CI's compose isolation job runs with the hardened file.
- **Effort:** S.

### P1.11 Scheduled off-host checkpoint export (ADR-005 §13)
- **Why remediation, not a feature:** ADR-005 and EVIDENCE_BUNDLE.md say a chain cut short is detected only against a checkpoint kept off-host. Today keeping one is a cron line the operator writes (`INSTALL.md`, "Copy checkpoints off-host"), and SLO E-4 has no signal ("Not built"). An exported chain therefore can't reveal a truncated tail in any deployment that skipped that step. Agent evidence has the manual path; the credit chain's export is still pending (ADR-005, SECOND_REVIEW) and follows D12.
- **How:**
  1. Ship the job instead of describing it: a `checkpoint-export` service in `deploy/docker-compose*.yml` that runs `kavach-evidence checkpoints --latest` as the read-only `kavach_auditor` role on an interval and writes each checkpoint to an S3-compatible bucket with **object lock** (compliance mode, retention set by the operator). Use MinIO locally and in CI; any S3 object-lock store in a deployment. Prefer the MinIO client (`mc`) in the sidecar to a new Rust S3 dependency; a Rust client needs the owner's yes (§1.2). *(As built 2026-11-30, owner-approved: two jobs, `checkpoint-export` (Kavach image, `kavach_auditor`, outbox) and `checkpoint-upload` (`amazon/aws-cli`, create-only `If-None-Match: *`, write-only credential; an existing object is logged and left); `pgsty/silo` (AGPLv3, test only) as the CI store, both pinned by digest; standard S3 calls only, except the store's user set-up. Defaults 60 s each; the gap they leave is stated in INSTALL.md and SECURITY_PROPERTIES.)*
  2. The job writes the time of its last successful copy where Prometheus can read it, and an alert fires when it's older than the SLO E-4 bound. This closes the "Not built" row in `docs/SLO.md`.
  3. *(Amended 2026-11-30, owner: no Rust S3 client.)* `kavach-evidence verify-bundle` gains `--kept-checkpoints <dir>`, and `scripts/fetch-kept-checkpoints.sh` (the AWS CLI, every object version) fills that folder from the bucket, one `.json` file per object. The verifier treats everything in the folder as untrusted input: only regular `.json` files of one checkpoint each, at most 64 KiB, never a folder inside the bundle; anything else is refused, not skipped. The file form (`--expect-checkpoint`) stays, and the two merge into one set. Python parity in `conformance/kavach_verify.py`.
- **Tests (CI, MinIO):** write records → checkpoint copied → as the DB owner, delete the last N records → export and verify against the bucket → **fails with a truncation error**. Overwriting or deleting an object in the bucket is refused. A stalled job trips the alert (`promtool test rules`).
- **Amended 2026-11-27: what a kept checkpoint must pin down.** A checkpoint already carries its chain, `seq`, head hash, `prev_checkpoint_hash` and key (`docs/specs/evidence-bundle.md` §6), and JCS makes it unambiguous. The export adds:
  - **Identity:** object key `<tenant>/<partition>/<seq>-<hash>.json`. Never overwrite; the bucket keeps every checkpoint, not only the newest.
  - **Tenant binding:** the verifier refuses a kept checkpoint whose tenant or partition differs from the bundle's.
  - **Rollback detection:** the verifier reads all kept checkpoints for the partition and checks that their `seq` increases and their `prev_checkpoint_hash` links. A fork, a gap in the links or a lower `seq` than one already kept is a failure. That catches a chain rolled back and re-grown, which one kept checkpoint alone can miss if it's older than the rollback point.
  - **Freshness:** the verifier reports the age of the newest kept checkpoint, and `--max-checkpoint-age` turns an old one into a failure.
  - **Trust boundary:** for the customer-verifiable model (P1.8), the customer owns the bucket and gives the export a write-only credential (`s3:PutObject`, no delete, no lifecycle change). With a vendor-owned bucket the property is vendor-managed and the row says so.
  - **Claim limit:** completeness covers only records at or before the newest kept checkpoint. Anything after it is reported as not covered, as `no_kept_checkpoint` already is (EVIDENCE_BUNDLE.md).
- **Extra tests:** a kept checkpoint from another tenant → refused; two kept checkpoints that don't link → failure; a stale newest checkpoint with `--max-checkpoint-age` → failure.
- **Acceptance:** the truncation test passes on CI; INSTALL.md replaces the cron line with the service; the SECURITY_PROPERTIES completeness row names the job and stays **Conditional** (it holds only when the bucket is outside the operator's control).
- **Note:** this also supplies the "off-host checkpoint copy" the restore drill hold needs (§1.8). It is not the `EvidenceAnchor` port (ADR-005 §5), which stays later.
- **Delivery (owner, 2026-11-30):** two PRs, both before P1.8: (1) the verifier's folder form and its Python parity; (2) the export and upload services, the E-4 alert and the CI job. Test store `pgsty/silo` and uploader `amazon/aws-cli`, both pinned by digest, standard S3 calls only; silo is test and dev only (AGPL) and never in the image. `promtool` from `prom/prometheus`, CI only, by digest. Agent chain only: D12 (a) leaves credit off by default, so the credit chain's kept-checkpoint verification is out of scope.
- **Effort:** M. **Review:** SECOND_REVIEW (evidence).

### P1.12 Reference demo: the attack walkthrough (day-30 deliverable)
- **Why:** discovery needs something to show, and one reproducible run is more convincing than a feature list. Most parts exist: `scripts/demo.sh`, `kavach-mock-provider`, `kavach-sim`, `kavach-attacks`.
- **How:** a script, `scripts/attack-demo.sh`, built on `demo.sh`, that runs these steps in order and prints, for each, the request, Kavach's decision and the evidence record ID:
  1. a legitimate action under a mandate succeeds (receipt issued, provider sends);
  2. a non-holder of the mandate is blocked (the AUTHZ-01 case, after P0.2);
  3. an approval whose action was modified after approval is refused;
  4. a replayed receipt is refused (forward-once);
  5. a stale record version is refused by the mock LMS's compare-and-set (**needs MVP.2**; until then the script prints "not yet built" for this step, never a faked result);
  6. a revoked mandate (`loan.paid`) is blocked;
  7. a cross-tenant request is refused;
  8. a direct-to-provider bypass is refused (provider mode, ADR-015; network boundary, ADR-007);
  9. an auditor exports the evidence and verifies it offline with both the Rust and the Python verifier, against the checkpoint kept by P1.11.
- **Tests:** the script runs in CI on every PR that touches it, and weekly; each step asserts its expected outcome, so it can't drift into a slide.
- **Acceptance:** CI green; a short README section ("See it in 5 minutes") with the command and the expected output. No latency or scale numbers in the output.
- **Scope rule:** demo and test code only. If a step needs a product change, that change is its own plan item, not part of P1.12.
- **Amended 2026-11-27: one conformance command over what already exists, not a new framework.** Add `scripts/conformance.sh` and a one-page `docs/CONFORMANCE.md` index that run and list the existing pieces: the cvc5 properties (`kavach-cedar-analysis`), `kavach-attacks`, the `kavach-sim` oracle, the golden vectors (`crates/kavach-credential/tests/vectors/`), the Python verifier (`conformance/`), the JS cross-check (`scripts/jose-crosscheck/`) and the port conformance suites (`kavach-ports-testkit`). The demo's steps reuse the same cases. Add the vectors these don't have yet, checked by Rust, Python and JS alike: JCS member order for non-ASCII and non-BMP keys (RFC 8785 sorts by UTF-16 code units), a string with escapes, a number at ±(2^53−1) and one past it, a duplicate member, an unsupported version, a wrong audience, and a token signed by a retired key. JCS number limits (`kavach-ports/src/jcs.rs:7-10, 88`) and duplicate members (conformance README) are already tested.
- **Why it matters beyond Kavach:** a third party can run the command against its own verifier or resource server. That is the start of the conformance-tooling moat, and it costs little because the parts exist.
- **Effort:** S–M.
- **Done 2026-12-01.** PR B (#295): `scripts/conformance.sh`, `docs/CONFORMANCE.md` and the edge-case vectors. PR A (#296): `scripts/attack-demo.sh`, run by ci.yml on every code PR (after the demo users sign in) and weekly by acceptance-gate.yml. Each step:
  - **Step 1** asserts one of two outcomes, chosen by the IST clock: delivered between 08:00 and 19:00, refused for the contact window outside those hours.
  - **Step 2** uses the catalogue's AUTHZ-01 probe, a non-holder's over-ceiling plan, and expects BLOCK `no_matching_permit`. A non-holder's reminder outside the window would be refused by the window rule first.
  - **Step 3** approves in the console, as `demo-approver`, after step-up. demo.sh generates a fresh review-snapshot key and grants the approver role maker-checker on each run.
  - **Step 4** follows the owner's ruling: no second send, and 409 for a changed call.
  - **Step 5** prints "not yet built" (MVP.2).
  - **Step 7** uses `kavach-dev sor-event --tenant` (dev-only).
  - **Step 8** checks the provider's own refusal. Its network half is covered by the CI job "Network isolation (compose)", and the script names that job.
  - **Step 9** requires clean verification from Rust and Python against the kept checkpoint. This closes the two findings from the original walkthrough (P1.14 and P1.15).
- **Open risk (owner):** the weekly cron (Sundays 03:00 IST) always falls outside the contact window, so the weekly run never asserts a delivery; PR runs do when they land in the window. Options: a second cron time inside the window, or a development clock on `kavach-api` (a product change, its own item).

### P1.13 Gate out-of-scope components behind cargo features (D12 approved)
- **How:** per D12 (a). One PR per component (credit governance, task taint, model route). Each gets a `feature = "<name>"` default-off in `kavach-api`; routes, CLI flags and background tasks register only when it's on; OpenAPI marks the routes as feature-gated. CI adds an `--all-features` build and test job; the default job builds without them.
- **Tests:** the default binary returns 404 for the gated routes and refuses the gated flags with a clear message; the `--all-features` job runs the existing suites unchanged.
- **Acceptance:** default `kavach-api` binary has no credit, taint or model routes; P1.6's route matrix runs in both builds.
- **Follow-up from S7 (#280, `a37c874`):** the compose `checkpoint-key-init` service and the credit-only checkpoint-key requirement apply only when the credit feature is on. With it off, the default compose doesn't start that service and the API doesn't ask for the key.
- **Amended 2026-11-27: show the reduction, don't assume it.** The PR records, for the default build before and after: routes (from OpenAPI and the router), CLI flags and env vars, background tasks started, `cargo tree -e normal` crate count, binary size. If a component removes no dependency and no task, say so. **What gating doesn't remove:** the tables and migrations stay (released history), so the DB schema and the runtime role's grants don't shrink; the external review scope shrinks only for code that isn't compiled.
- **Effort:** S–M per component. **Band:** 3.

### P1.14 Specify `review_action_hash` in the evidence bundle spec (finding from P1.12, done)
- **Finding:** since `04d9be0` (2026-11-17), every HUMAN_REVIEW `agent_decision` record carries `review_action_hash`, the exact-action digest an approval binds to. The Rust record format and the Rust verifier accept it (`kavach-ports/src/bundle.rs`, `AGENT_DECISION_MEMBERS`). `docs/specs/evidence-bundle.md` doesn't define it, so the Python verifier, written from the spec alone, correctly refuses any export that holds such a record: "members its kind does not define: ['review_action_hash']". The Rust–Python agreement test and the vectors hold no HUMAN_REVIEW record, so CI didn't see it. `scripts/attack-demo.sh` step 9 prints the refusal as this finding and counts it as no pass.
- **How (needs an owner decision: evidence format):** define the member in the spec (what it is, when present, that it's covered by the record hash). Then update the Python verifier from the spec, and add a HUMAN_REVIEW record to the agreement test and to a vector. Neither verifier changes before the spec does.
- **Effort:** S.
- **Done 2026-12-01 (owner: yes; it documents what Kavach already writes, so the format does not change).** `docs/specs/evidence-bundle.md` §4.3 defines the optional member and §10.2 the new vector `bundle-v5-review` (a review, the approved call and an ordinary PASS, with outcomes and a checkpoint). Rust (`tests/vector.rs`), Python (`conformance/test_kavach_verify.py`) and Node (`scripts/jose-crosscheck/review.mjs`) each verify it and refuse a copy whose `review_action_hash` changed. The Python verifier gained the member from the spec; the Rust verifier needed no change. `scripts/attack-demo.sh` step 9 no longer accepts the Python refusal: anything but a verification fails the step.

### P1.15 Approved proposals count as unprotected in a bundle (finding from P1.12, implementation in progress)
- **Finding:** an approved `propose_plan` (a released HUMAN_REVIEW) records a single-use `credential_id`, but a proposal sends nothing, so no outcome follows.
  - The verifier first reports "allowed action(s) have no recorded outcome".
  - Later an outcome `unknown`, reason `outcome_not_recorded`, is written. The verifier then reports it as "sent, result not known", which is untrue for a proposal.
  - Either way, a bundle holding an approved proposal never verifies clean (exit 2).
- **Selected fix:** omit credential fields for proposal-only actions, including approved releases. Keep the one-use release binding. Test the signed bundle with both verifiers and require a clean result in walkthrough step 9.
- **Recovery:** match the recorded registry digest before excluding proposals. Report missing-credential faults in a separate bounded query so recoverable sends retain their batch.
- **Effort:** S–M.

**P1 exit:** all P1 acceptance checks pass on CI; SECURITY_PROPERTIES re-verified row by row (CI log links); PARTNER_PILOT phase 1 (shadow) prerequisites met.

---

## 5. Phase 2: hardening (before sync enforcement)

### P2.1 Async evaluate path (PERF-01); includes roadmap "lock-poisoning recovery"
- **Problem:** `state.rs:164` holds a `std::sync::Mutex<EvaluateService>` across a blocking DB append (`postgres/evidence.rs:294-296` `block_in_place` + `block_on`). `state.rs:546-551` takes a global async lock and queries the DB on every request.
- **How:**
  1. Make the EvidenceStore append async: add an `async fn append` to the port (ADR-006 §7 already plans it), keep a sync shim for the CLI and batch, and implement it natively in Postgres.
  2. Split `EvaluateService` into immutable parts (policy, packs) held in an `ArcSwap` and per-call state. Remove the process-wide mutex. Where serialisation is genuinely required (chain head), it lives in the DB transaction, as for agent evidence.
  3. `ensure_runtime_pointer_current` reads an `AtomicU64` epoch kept by the existing 1 s watcher. Go to the DB only when the epoch changed.
  4. Lock poisoning: with no std mutex on the hot path, the poisoning concern there is gone. Audit the remaining `std::sync::Mutex` uses and replace any held across `.await` or I/O.
- **Tests:** existing evaluate suites; a new concurrency test (64 parallel evaluates on Postgres; no worker starvation, checked with a watchdog task that must tick every 100 ms); `kavach-bench evaluate` scenario added.
- **Acceptance:** local diagnostic shows throughput rising with concurrency up to the pool size (labelled local, non-qualifying). The qualifying number waits for P2.2.
- **Effort:** M. **Review:** SECOND_REVIEW (evidence, signing).

### P2.2 Benchmarks
- **Now:** add evaluate and agent-commit scenarios to `kavach-bench`, with c = 1, 8, 64, 256 and pool sizes 5, 20. Publish local diagnostics, labelled.
- **On hold:** the qualifying reference-machine run (Ubuntu 24.04, 4 vCPU, 16 GB, TLS Postgres 16). Do it when a free matching machine exists.
- **Acceptance:** `docs/PERFORMANCE.md` has the scenario definitions and the latest labelled results. No NFR claim before the qualifying run.

### P2.3 Observability and readiness (OBS-01, OBS-02)
- **How:**
  - **SLIs** (`docs/SLO.md` from draft to v1): (1) decision latency p99 per surface, (2) evidence commit success ratio, (3) outcome resolution within 5 min. Recording rules and multi-window burn-rate alerts in `deploy/prometheus/`.
  - **Alerts:** credit-checkpoint stall, off-host checkpoint lag, pool saturation (`kavach_db_pool_in_use / max`), background task exits (P1.4), clock unsynced. Each alert carries a `runbook_url` pointing at `docs/runbooks/`.
  - **Readiness:** `/ready` also checks the signer (HSM session or key loaded), trusted-time sync, and the lease. Decide on a public liveness endpoint (D10 revisit).
- **Tests:** alert rules have `promtool test rules` cases; readiness unit tests for each failure.
- **Effort:** M.

### P2.4 Migration safety and recovery (DATA-06, ops readiness)
- **How:**
  - If D6 = (b), add 052-series replacements for the 046 backfill.
  - Write the policy for `CREATE INDEX CONCURRENTLY` and lock levels in `docs/MIGRATIONS.md`.
  - Add a rehearsal script that loads 10⁶ synthetic decision events and runs all migrations, recording the times.
- **On hold:** the deployment restore drill with measured RPO and RTO, until the owner provides the deployment materials.
- *Note (2026-11-27):* D6 was approved as (a), so the first bullet above (052-series replacements) does not apply; 052 and 053 belong to P1.5.
- **Effort:** M.

### P2.5 HA acceptance (on hold, Docker)
- Run the Compose HA acceptance in CI 3× green before opening the replica gate. Until then the docs say "single active, failover tested locally on Postgres only".

### P2.6 Attested server artifact (OPS-REL)
- **How:**
  - Extend `release.yml` to build the `kavach-api` image (digest-pinned base, `--locked`), push to GHCR, and generate an SBOM (`syft` or `cargo cyclonedx`) and provenance (`actions/attest-build-provenance`).
  - Document `gh attestation verify` in `docs/INSTALL.md`.
  - Sign or notarise the macOS CLI binaries, if distribution needs it.
- **Acceptance:** a tagged release produces an image with verifiable provenance (CI log).
- **Effort:** M.

### P2.7 Security low-severity batch
Small PRs, one theme each:

| Theme | Items |
|---|---|
| Console login DoS | Per-client (IP + UA hash) limiter; evict the oldest pending login; TTL 5 min (SEC-LOGIN) |
| SoR ingress | Cheap kid/format pre-check before spending the rate bucket (L-02); spend the replay guard inside the insert transaction (L-01) |
| Error hygiene | gRPC fixed messages (L-06); agent stop responses; release lookup `.ok().flatten()` → logged, counted, fail closed (L-10); the governed model route answers an oversize body with 400, not 413 (every body rejection there is 400; found in S8 #282, owner 2026-11-29: leave as is until this batch) |
| Headers | HSTS when TLS is on; Permissions-Policy (L-07) |
| Ordering | ~~Change-request approve, reject and cancel authenticate before lookup (L-05)~~ done with P1.6 (#289) |
| Identity | Namespace the Cedar User id by identity source (L-04) |
| Crypto hygiene | `subtle` compare of OAuth state (I-03); `Zeroizing` key seeds (I-01); logout audit metric (I-02) |
| Redaction | One shared detector for PAN (case and spacing variants), UPI VPA, IFSC, with a corpus test shared by telemetry and `detect.rs` (L-08). Follow the design rule: exempt by field type, never widen the global regex |
| Hygiene | `replay_guard` background purge (L-09); batch NDJSON streaming with a size cap (L-11); remove the dead broker revoked set or wire it (L-03) |

### P2.8 Test depth (TEST-02, L-16)
- Shared conformance suites in `kavach-ports-testkit` for the 7 dual-adapter ports (taint, approvals, step-up, consent, preferences, reference destinations, release records), run against both memory and Postgres.
- `cargo-mutants` on `kavach-authz` and `kavach-evidence::bundle_verify` (already authorised in the roadmap); record the score and triage the survivors.
- Move test fixtures out of production crates behind `cfg(any(test, feature = "test-support"))` (L-17).

### P2.9 Retention and erasure (DATA-08 implementation, per D7)
- Per-pack retention: config in the signed pack; a scheduled, batched retention job (keyset paging, bounded transactions, statement timeout); tombstones keep chain verifiability.
- Erasure: crypto-shredding of per-subject data keys in the reference vault (`kavach-keys/src/evidence_keys.rs`), so the evidence chain stays verifiable while content becomes unreadable. Agent-track retention parity.
- **Needs:** an ADR first (ADR-020). The design touches the evidence format, so the owner decides.

### P2.10 Governance and external review (OPS-GOV, MAINT-01)
- Branch protection per D8; a CODEOWNERS file for `crates/kavach-{authz,keys,credential,dataplane,storage/migrations}`.
- Commission one external review of the top 5 SECOND_REVIEW areas: authz combiner and Cedar policies, credential broker, evidence chain and bundle verify, HA fencing, console login.
- *Scope reconciled 2026-11-27:* under D11 (a) the review waits for a go and is narrowed to the MVP scope: the authz combiner and Cedar policies, the approval flow, the credential and receipt (MVP.1, MVP.2), the evidence chain, bundle verification and checkpoints (P1.11). HA fencing waits for the HA hold (P2.5); console login moves to P2.7's batch unless a partner exposes the console. Components gated off by D12 are out of scope. The branch-protection half above goes ahead now (D11).

**P2 exit:** benchmarks published (qualifying if the hold is lifted); SLO v1 with tested alerts; attested image; external review report with Highs closed; restore drill done or explicitly still on hold.

---

## 5A. Hand-off to the MVP (list approved 2026-11-27; starts only after a day-30 go)

These aren't defects, so they don't belong in P1 or P2. They are the product the strategy review recommends, and nothing above builds them. Listed here so a go decision has a ready starting list. The owner approved the list and its order on 2026-11-27; the work itself still starts only on a go.

| ID | Item | Why it's needed | Done when |
|---|---|---|---|
| MVP.1 | **Receipt verifier library**, in two parts (amended 2026-11-27). **(a) Stateless check:** signature, issuer, audience, key id against the customer's trusted keys (with rotation), expiry with a stated clock skew, action hash, canonical form. **(b) Consumption port:** a small interface the resource server implements, "consume `jti` once, atomically", with a Postgres reference and the semantics of the mock provider's existing store (`kavach-mock-provider/src/lib.rs:18-58`: exact repeat → stored result, same `jti` with other claims → conflict, store full → fail closed) | (a) works offline and can say only "this receipt is genuine and unexpired". Replay prevention needs state, so (a) must never report a receipt as unused. (b) is where single use is enforced, in the customer's system | (a) and (b) pass the conformance command (P1.12); (a)'s output never claims single use; the mock LMS uses both |
| MVP.2 | **Execution contract: consume and compare-and-set in one transaction** (amended 2026-11-27). The action hash binds the SoR record version Kavach checked. The resource server, in **one** transaction: consumes the receipt (MVP.1b), checks the record's current version equals the bound one, applies the write, records the result keyed by `jti`. Any check fails → roll back, answer `stale` or `replayed`. Crash before commit → nothing happened, and the receipt is unspent but expires within its TTL (≤15 s). Crash after commit → a retry with the same `jti` returns the stored result. Where the SoR can't share a transaction, the ADR states the weaker order (consume first, then conditional write) and its failure case (consumed but not applied → outcome `unknown`, reconciled by ADR-017). SoR events carry a monotonic `record_version`; Kavach refuses an event whose version is lower than one already applied for that record | Binding the version only records what was checked; only the system of record can close the time-of-check gap (a borrower who repays mid-flight). Ordering by event time already exists (ADR-012: idempotency by event id, late revocation, `insert_unless_closed`, tests `kavach-mandate/tests/{ordering,late_revocation,atomic_revocation}.rs`); a version number makes "older than what I have" exact instead of time-based | A short ADR; the mock LMS enforces it; tests: two receipts for the same record version race → exactly one applies; kill between consume and write (single-transaction mode) → neither happened; replay after commit → stored result; lower `record_version` event → refused. P1.12 step 5 runs for real |
| MVP.3 | **Reproducible past decisions, plus `kavach-evidence reevaluate`** (amended 2026-11-27). Today each record carries a digest of the compiled-in schema and policies and the tool registry, and `build` = crate version only (`authorize.rs:217-229`); the policies are `include_str!` in the binary (`kavach-authz/src/lib.rs:29-30`). A digest alone can't be re-run. Add: (1) `build` gains the git commit and the `cedar-policy` version (pinned `=4.13.0`, `Cargo.toml:117`), since evaluation semantics belong to the engine version; (2) the exact policy and schema text is retrievable by digest: published with each release as a content-addressed file, and included in evidence bundles that reference it; the verifier checks text against digest; (3) the full Cedar request, stored per D13; (4) the command re-runs the decision with the recorded engine version and reports `same`, `different`, `inputs_erased` or `policy_unavailable` | Turns "correctness" from a claim into a check a third party can run (assurance level 3). Without the text and the engine version, "reproducible" is a promise | Re-evaluating a recorded decision in CI gives `same`; a changed policy gives `different`; an erased subject gives `inputs_erased`; the bundle verifier refuses policy text that doesn't match the digest |
| MVP.4 | **Versioned semantic specification, mapped to standards** (amended 2026-11-27). `docs/specs/` already has versioned specs for credentials, evidence bundles, mandates and SoR events. Add the missing objects, approval and receipt/execution contract (MVP.2), in the same style: one versioned document each, unknown versions refused. Then map them to OAuth RAR `authorization_details`, Transaction Tokens and AP2 mandates; invent a field only where no standard has one, and say so. Keep lending terms (DPD, waiver, IST contact window) in a "lending profile" section, not in the core objects | Buyers and their identity providers already speak these; a private format is a reason to say no. A spec is also what MVP.1's other-language ports are written from, as `conformance/kavach_verify.py` was | Specs for approval and receipt merged; an ADR with the mapping; the verifier accepts the standard form; the Python verifier implements the new specs from text alone |
| MVP.5 | **Minimal integration SDK and one reference resource-server adapter** (proposed 2026-11-27). Agent side: one library (Python first, since most agent frameworks are Python) with three calls: `authorize(action)`, `await_approval(id)`, `execute(receipt)`; plus one MCP middleware that wraps a tool call with them. Resource side: the mock LMS, built only on MVP.1 and MVP.2, as the worked example a lender copies. No other connectors until a customer asks | The overview (`docs/OVERVIEW.md` §5) promises SDK/middleware integration and the plan had no item for it. One working integration proves the model; many speculative ones only add surface | A deterministic agent drives the P1.12 demo through the SDK only; the mock LMS uses only the published libraries; SDK has no telemetry and no network calls except to Kavach |

**Gate:** a day-30 **go** (D11). The list is approved (2026-11-27). On a STOP, none of these start. Order on a go: MVP.4 specs for approval and receipt first (the others are written from them), then MVP.1 and MVP.2 together, then MVP.5, then MVP.3 (needs D13 and the P2.9 key design).

**Not added (2026-11-27):** further domain policy packs. Lending terms live in `policies/agent.cedar` today (contact window, waiver ceiling); extracting them into a pack is P3.6 and waits for a second domain with demand. The existing CEL packs (`packs/finance`, `kavach-policy`) stay as they are.

---

## 6. Phase 3: scale and optimise (trigger-based)

| ID | Item | Trigger | Done when |
|---|---|---|---|
| P3.1 | Evidence partitions by subject hash per tenant; signing outside the head lock where the chain design allows; pool > 5 (PERF-02) | Benchmark shows head-row saturation, or > ~200 rps per tenant needed | c = 64 bench scales with the partition count |
| P3.2 | Split `kavach-api` (`dataplane.rs` into modules, `-http` crate); move CEL out of `kavach-ports`; narrow `pub mod` (ARC-01, ARC-02) | Second engineer joins, or full builds > ~5 min | No file > 800 lines in `kavach-api/src`; `kavach-ports` has no adapter dependency |
| P3.3 | TOML config file; flag groups flattened (L-18) | First partner install | Partner config is one file, validated at start |
| P3.4 | Sharded or Merkle-batched evidence; active/active | 10–100× load is contractually needed | ADR with benchmark evidence accepted |
| P3.5 | Opt-in OpenTelemetry export to a local collector | A partner requires it | Off by default; documented |
| P3.6 | Move lending terms out of `policies/agent.cedar` into a domain pack; the core keeps only generic mandate, approval and receipt rules | A second domain with a paying or committed customer | The lending demo passes unchanged on the pack; the core policies name no lending term |

---

## 7. Dependencies

```mermaid
flowchart LR
  D[Owner decisions D1-D13] --> P04
  P04[P0.4 url bump] --> P07
  P05[P0.5 repo security] -.-> P06
  P06[P0.6 backup] --> P07
  subgraph P07[P0.7 slices in order]
    S1 --> S2[S2 + P0.1] --> S3[S3 + P0.2] --> S4 --> S5[S5 + P1.4] --> S6[S6 + P0.8] --> S7[S7 + 046 fix] --> S8[S8 + P0.3] --> S9
  end
  P09[P0.9 docker] 
  P07 --> P11[P1.1 hardening default] --> P110[P1.10 compose]
  P07 --> P12[P1.2 migrate cmd] --> P110
  P07 --> P13[P1.3 timeouts] --> P21[P2.1 async evaluate] --> P22[P2.2 bench]
  P07 --> P15[P1.5 triggers]
  P07 --> P16[P1.6 authz matrix]
  P07 --> P17[P1.7 model timeouts]
  P03x[P0.2 done] --> P18[P1.8 docs]
  P07 --> P111[P1.11 off-host checkpoints] --> P112
  P03x --> P112[P1.12 reference demo]
  P07 --> P113[P1.13 feature gates, D12]
  P111 --> P18
  GO{day-30 go} --> MVP[5A MVP.1-MVP.5]
  MVP -.-> P112
  P22 --> P31[P3.1 partitions]
  P13 --> P23[P2.3 observability]
```

---

## 8. Risks of executing this plan

| Risk | Mitigation |
|---|---|
| Intermediate slice commits don't build (as with `step_up.rs`) | Full local check at every cut point; move the cut if needed; fix-forward commit |
| Merge conflicts across slices in `authorize.rs` and `dataplane.rs` | Resolve once in the merge-from-main commit; re-run the full suite; keep P3.2's split until after landing |
| The hardening default (P1.1) breaks dev and demo flows | Change `kavach init`, demo and compose in the same PR; CHANGELOG "breaking" |
| New triggers (P1.5) break a legitimate runtime update path | Grep the runtime SQL first; Postgres tests for normal flows in the same PR |
| Timeouts (P1.3) cause false failures under slow CI Postgres | Configurable defaults; CI sets a generous profile; the fault test asserts bounds, not exact times |
| Plan fatigue while features wait | D9 puts P0 first; P1 items are each S–M and independent |
| Public backup exposes something sensitive | Scan before pushing (P0.6 step 1); owner decides |
| Phase 1 crowds out discovery | Header rule: discovery starts day 1; P1 is time-boxed in bands (§4); band 3 waits for the go/stop |
| The demo turns into feature work | P1.12 scope rule: demo and test code only; product changes are their own items |
| Off-host export gives false comfort when the operator controls the bucket | The completeness row stays Conditional and says so (P1.11) |

---

## 9. Tracker

Status values: `todo`, `blocked (Dn)`, `in progress`, `PR #`, `done (commit)`. The roadmap column maps to the 2026-11-14 roadmap.

| ID | Item | Closes | Phase | Roadmap | Effort | Status |
|---|---|---|---|---|---|---|
| P0.4 | Bump `url`, clean the audit config | SUP-01 | 0 | 0.2 follow-up | S | done 2026-11-24: #268 merged (`7fb646f`), CI green |
| P0.5 | Repo security features | SUP-01 | 0 | new | S | done 2026-11-24 (vulnerability alerts, Dependabot security updates, secret scanning, push protection) |
| P0.6 | Backup push, worktree clean-up | PROC-01 | 0 | new | S | backup pushed 2026-11-24 at `ca39a55` (push-protection bypass by owner, placeholder Twilio SID in a test); 14 merged worktrees removed 2026-11-24; remaining ones are in use or unmerged |
| P0.7 | Land S1–S9 | PROC-01 | 0 | new | M | done 2026-11-29 (`git rev-list --count origin/main..ca39a55` = 0; backup ref deleted 2026-11-30 per D1): S1 merged (#274, `13ca84d`; fix-forwards: clippy, SECOND_REVIEW rows, three console e2e specs); S2 merged (#275, `fa00726`; fix-forwards: P0.1, migration notes 025/026, all-targets build + clippy, approve_human_review role hint, literal step-up route, Postgres timestamp precision in a test); S3 merged (#276, `0029955`; fix-forwards: P0.2, migration 030 rewritten to respect append-only `agent_decisions` (upgrade test), two Postgres tests isolated to their constraint, bench/cli compile fix, clippy splits, OpenAPI 3.1 null unions, regenerated console API types, exact "Record id" e2e locators, review snapshot expiry compared to the microsecond (404 on Linux + Postgres)); S4 merged (#277, `07a0488`; fix-forwards: console API types, bench config compile fix, clippy refactors, 035 grant test, dev fixtures valid from 2026-01-01 for the sim calendar, D17 snapshot lifetime on the stack clock (also fixes main's time-of-day scenario06/D17 failures), Postgres fixtures and `kavach dev up` seed consent/preferences through signed authority updates, backlog demo/bench seeding cherry-picked (`d44910f`, `737ee2e`), compose isolation stack seeds before issuing, SoR routes exempt from console coverage); S5 merged (#278, `3d019ab`; fix-forwards: lease-start error after merge, expired lease fences without its task (red test first), lease task supervised with exit metric/alert and non-zero exit, workspace clippy, MIGRATIONS 039–040 + SECOND_REVIEW row, `/ready` coverage exemption, `kavach simulate`/`demo` gauge parse broken by the backlog's `tenant_id` label, 040 storage trigger test, console API types for `/ready`; the backlog's HA CI jobs had never run green: outage step on Ubuntu 26.04 (no `postgresql-16`; distro default PG 18), outage cluster socket dir, HA Compose config readable by the non-root image user, startup logs on failure); S6 merged (#279, `afc86c4`; fix-forwards: P0.8, workspace clippy, MIGRATIONS 041–045 + 044 lock/rollback note, CHANGELOG, SECOND_REVIEW P0.8 note; backlog tests red on Postgres: final authority-update counts, cross-tenant shared credential id vs global 010 unique, audit reads in `default`); S7 merged (#280, `a37c874`, CI run 46236244524; fix-forwards: DATA-06 rewrite of 046 test-first — draft fork guard ineffective and quadratic, >15 min at 20k events; restored 038 runtime `reference_destinations` grants dropped by 046; merge-broken `ApiConfig` initializers; workspace clippy; OpenAPI credit-only description; MIGRATIONS 046–048 lock/rollback; CHANGELOG; SECOND_REVIEW ADR-005 rows; slice conflict S5×S7: pilot/HA compose had no checkpoint key → `checkpoint-key-init` service + `kavach-keys` in image; missing key exits 78 naming the fix (test-first); key-init prints kid + public key; PARTNER_PILOT backup note; HA acceptance race fixed (either API may win the first lease). Owner decisions 2026-11-29: checkpoint key stays mandatory (fail closed, D5); #266 stays after S9; key-init gated on credit feature under P1.13/D12); startup-log password fix (#281 merged `39c323e`, CI run 46242099328: banner printed `--database-url` with its password; CI logs checked, only throwaway passwords, nothing to rotate) landed before S8; S8 merged (#282, `b9a2453`, CI run 46258222285; P0.3 done inside the slice test-first; fix-forwards: `decide` arity after AUTHZ-01 + bench duplicate field, workspace clippy, stale console API types (missing `/v1/models/{role}/invoke`), MIGRATIONS 049–050, reason catalog missing 3 model codes, export golden test vs never-rewritten v4 vector (manifest compared at current version + signature verified), console coverage exemption for the agent model route); S9 merged (#283, `dceea28`, CI run 46280323052; FR-5 task taint; fix-forwards: merge resolution of `decide(..., task_tainted, with_approval)` `f47bcdf`, 051 kept 038 `reference_destinations` grants `213060d` (same defect as 046), `task_tainted` reason catalog entry `eecb3af`, MIGRATIONS 051 + CHANGELOG + SECOND_REVIEW row `7bf8bbe`, console API types for the tool route 503 `811ef99`, workspace clippy `227b7ec`); after S9: #266 (minimatch/typescript-eslint, Dependabot rebased) merged `f723772`; its main run 46287662864 went red on RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend, published 2026-11-29, nightly-only in 4.1.3) → #285 merged `0817ef7`: reasoned ignore in deny.toml + .cargo/audit.toml, review trigger jsonwebtoken → ed25519-dalek 3 or 2027-02-28 |
| P0.1 | Test build fix (S2) | PROC-01 | 0 | new | S | done: `37c37ec`, merged in #275 (`fa00726`), CI green |
| P0.2 | AUTHZ-01 fix (S3) | AUTHZ-01 | 0 | new | S–M | done 2026-11-28 in S3 (#276): kavach-authz + dataplane re-run with approval, cvc5 properties, attacks v9, SECURITY_PROPERTIES row 56 (row 86 with the taint slice) |
| P0.3 | `/proxy` remove or gate (S8) | SEC-PROXY | 0 | new | S | done in S8 (#282, `b9a2453`): route removed, 404 + no-ungoverned-forward test first, SECOND_REVIEW row, CHANGELOG Breaking line |
| P0.8 | Tenant in change requests (S6) | TEN-01 | 0 | new | S | done: fixed test-first in S6 (#279, `afc86c4`; memory + Postgres red→green, cross-tenant approve 404); audit rows also bind the tenant |
| P0.9 | Docker context, healthcheck | SEC-CTX, OPS-HC | 0 | new | S | done 2026-11-24: #267 merged (`244feef`); context check runs in CI (isolation.yml) |
| P1.1 | Hardening by default, loopback | CFG-01 | 1 | 1.1 | S–M | done: #287 (`70f35d1`), failing tests first (`15701c5`), CI green including the hardened HA compose start over TLS. Owner 2026-11-30: loopback rule narrowed to `principal_header` and `access_control_none` (any listener, whatever the flags); `--insecure-dev` no longer accepts the header with OIDC or mTLS configured; the pilot API terminates TLS (`scripts/pilot-api-tls.sh`, `kavach-probe` healthcheck, HA script over https) |
| P1.2 | `migrate` one-shot | SEC-DBOWN | 1 | new | S–M | todo (band 3) |
| P1.3 | DB timeouts, task limits | REL-03 | 1 | 1.2 | S–M | todo (band 2; step 4 band 3) |
| P1.4 | Task supervision | REL-04 | 1 | new | S | in progress: lease parts done in S5 (#278, `3d019ab`: deadline fence, supervised lease task, `kavach_background_task_exits_total`, `KavachBackgroundTaskExited`); non-lease tasks todo (band 2) |
| P1.5 | DB triggers and grants (052, 053) | SEC-STATE, DATA-07 | 1 | new | S–M | done: #288 (`43eb785`): mandate and contact-counter guards, column grants, tenant-composite role-binding FKs (052); append-only credit evidence and audit tables (053); cap race at 64 on Postgres (`0a08e77`). **Follow-up done:** #290: migration 054 validates the role-binding tenant keys for every row and refuses the upgrade, naming the MIGRATIONS.md 052 cleanup query, while pre-P0.8 cross-tenant bindings remain |
| P1.6 | Authz route matrix test | TEST-01 | 1 | new | S–M | done: #289: `route_authz_matrix.rs` over every operator, agent and SoR route; found and fixed 8 operator routes that read the body or a record before the caller; closes P2.7's L-05 (Ordering); local mutation checks in the PR |
| P1.7 | Model timeouts, reconcile | REL-05 | 1 | new | S–M | held under D11 (a) |
| P1.8 | Docs match code, freshness CI | DATA-08 (claims), MAINT-03 | 1 | L14, 4 (docs drift) | S | done (band 1): `docs/align-claims-2026-11`, every row of the P1.8 table plus `scripts/check-docs-freshness.sh` in CI |
| P1.9 | CI hygiene, a11y required | OPS-SCHED, UX-01, L-14 | 1 | UI-4 | S | todo |
| P1.10 | Compose hardening | L-13 | 1 | new | S | todo (band 3) |
| P1.11 | Scheduled off-host checkpoint export | ADR-005 §13 gap, SLO E-4 | 1 | new | M | done (band 1): #291 verifier folder form; PR 2 jobs, fetch of every version, alerts, CI test (write-only credential, lock, fork, truncation) |
| P1.12 | Reference attack demo, conformance command | discovery support | 1 | new | S–M | done (band 2): #295 conformance command and edge vectors; #296 `scripts/attack-demo.sh` in CI per code PR and weekly; findings P1.14, P1.15 |
| P1.13 | Feature-gate out-of-scope components | scope (D12) | 1 | new | S–M each | todo (band 3; D12 approved; after P0.7) |
| P1.14 | Specify `review_action_hash` (spec gap; Python verifier refuses HUMAN_REVIEW records) | P1.12 finding | 1 | new | S | done: spec §4.3, vector `bundle-v5-review` checked by Rust, Python and Node; walkthrough requires the Python verification |
| P1.15 | Approved proposals count as unprotected in a bundle | P1.12 finding | 1 | new | S–M | in progress: proposal-only actions carry no provider credential; verification and PR pending |
| P2.1 | Async evaluate path | PERF-01 | 2 | 1.5 (lock poisoning) | M | todo; held under D11 (a) |
| P2.2 | Benchmarks | PERF-01/02 | 2 | 2 (perf run) | M | partly on hold; held under D11 (a) |
| P2.3 | SLOs, alerts, readiness | OBS-01/02 | 2 | 2 (SLOs) | M | todo; held under D11 (a) |
| P2.4 | Migration rehearsal, restore drill | DATA-06 | 2 | 2 (rehearsal, drill) | M | partly on hold; held under D11 (a) |
| P2.5 | HA Compose acceptance | HA gate | 2 | 3 (HA) | M | on hold |
| P2.6 | Attested server image | OPS-REL | 2 | 3 (signed release) | M | todo; held under D11 (a) |
| P2.7 | Security low batch | L-01…L-11, I-01…I-03, SEC-LOGIN | 2 | 1.3, #218 | S each | todo (goes ahead under D11); L-05 done with P1.6 (#289) |
| P2.8 | Conformance suites, mutants | TEST-02, L-16, L-17 | 2 | 2 (mutants) | M | todo; held under D11 (a) |
| P2.9 | Retention and erasure (ADR-020) | DATA-08 | 2 | new | M–L | todo (D7 approved); held under D11 (a) |
| P2.10 | Branch protection, CODEOWNERS, external review | OPS-GOV, MAINT-01 | 2 | 3 (external review) | S + L | todo (D8 approved) |
| P3.1–P3.5 | Scale items | PERF-02, ARC-01/02, L-18 | 3 | 4 | — | trigger |
| MVP.1–MVP.5 | Hand-off to the MVP (§5A) | strategy review | — | new | M each | approved list; waits for a day-30 go |
| P3.6 | Lending terms into a domain pack | — | 3 | new | M | trigger |

---

## 10. Change log of this plan
- 2026-11-24: first version, from the application audit of the same date.
- 2026-11-27: after the strategy review (SIMPLIFY AND VALIDATE). Header relation line; D11 proposed (feature freeze applied to P1/P2); P0.2 gains the no-queue-entry test and the note on why step 1 matches the review's rule (1). No item's status changed.
- 2026-11-27 (later): after a second outside assessment. Header: discovery runs in parallel from day 1. §4: Phase 1 ordered into three time-boxed bands; the HA-lease parts of P1.3/P1.4 moved to band 3. New P1.11 (scheduled off-host checkpoint export), P1.12 (reference attack demo), P1.13 (feature gates, needs D12). P1.8 gains three wording rows (four assurance levels, formal-verification scope, availability). D12 and §5A (MVP.1–MVP.4) added as **proposals**, not approved. No existing item's status changed.
- 2026-11-27 (execution): asked to decide D11 and the push/merge go, the owner answered "check the updated plan and proceed accordingly". The updated plan's §4 bands already assume D11 (a), so D11 is applied as (a); say so if that reading is wrong. Slice pushes and PRs proceed under D2, and merges follow the owner's 2026-11-24 standing rule (merge with `gh pr merge --merge` once every required check is green; never red). S1 started.
- 2026-11-27 (third pass): after a technical review of the plan against the repository. Consistency fixes: D6 slice S6 → S7; P2.4's 052-series note retired (D6 = a); HA ordering (lease supervision stays in S5; only P1.3 step 4 waits for P2.5); P1 exit split into day-30 and full exit; P2.10 review scope reconciled with D11/D12; D11-held items marked in the tracker. Amendments: P0.2 formal property restated as two checkable properties plus two mutants and an error test; P1.3 single request deadline and a dependency-failure table; P1.5 counter concurrency test and tenant-composite FKs on `role_bindings`; P1.8 trust-model and canonical-form rows; P1.11 checkpoint identity, tenant binding, rollback, freshness and trust boundary; P1.12 conformance command and missing cross-language vectors; P1.13 measured reduction. Proposals (not approved): D13; MVP.1 split into stateless check and consumption port; MVP.2 single-transaction execution contract and monotonic `record_version`; MVP.3 policy text, engine version and inputs; MVP.4 specs for approval and receipt; MVP.5 SDK and reference adapter; P3.6 trigger. AWS bake-off method added to the header. No existing item's status changed except tracker labels for D11-held items.
- 2026-11-27 (decisions): owner approved D12 (a), D13 (a) (D11 already applied as (a)) and the §5A list (MVP.1–MVP.5, with its order) as recommended. §5A work still starts only on a day-30 go; P1.13 is band 3, after P0.7.
- 2026-11-29: P1.13 gains the S7 follow-up: `checkpoint-key-init` and the credit checkpoint-key requirement apply only with the credit feature on.
- 2026-11-30: P1.11 as built (owner decisions on #291): two jobs (export as `kavach_auditor`, create-only upload with a write-only credential), every object version fetched, `pgsty/silo` and `amazon/aws-cli` for CI, effort M; P1.11 done.
- 2026-11-30 (later): P1.8 done, the last item of band 1. The trust-model mapping is stated once (a property holds in the vendor-managed model unless its row says otherwise; only the off-host checkpoint row needs the customer-verifiable model), not as a new column on every row. Band 2 starts with P1.12.
- 2026-11-30 (band 1 accepted, owner): the trust model stays stated once until the first customer-enforced property exists (MVP.1/MVP.2), then becomes a column on every row. The fuzz crate is checked (format and build) in PR CI, and each scheduled workflow opens or updates an issue when it fails; every band report now lists the latest scheduled runs and their results. P1.12 starts with a brief.
- 2026-11-30 (P1.12, part 1): conformance command, `docs/CONFORMANCE.md` and the edge-case vectors (owner decisions on the P1.12 brief: every vector states accept or reject with a reason; disagreements are findings, not verifier changes; the retired-key vector is listed as not yet covered because only bundle keys can be retired). Rust, Python and Node agree on all 25 cases, so there are no findings. The attack demo (PR A) follows.
- 2026-12-01: P1.12 done (owner rulings on the brief: replay is "no second send" plus 409, never "refused"; no faked step; steps 3 and 8 checked first; weekly run in acceptance-gate.yml; step 8's network half covered by "Network isolation (compose)"; per-run review-snapshot key and approver binding in `.demo/`; `--tenant` dev-only with a test). New P1.14 and P1.15 from step 9, both **proposed**, awaiting owner decisions. The weekly cron's contact-window gap is recorded under P1.12 as an open risk.
- 2026-12-01 (later): P1.14 done (owner: yes, one PR). The spec defines `review_action_hash`; a human-review vector is checked by Rust, Python and Node; the walkthrough stops accepting the Python refusal. Tracker: P1.12's PR A is #296. P1.15 and the contact-window issue (#297) get briefs next, then band 2 in plan order, each item with a brief before code.
