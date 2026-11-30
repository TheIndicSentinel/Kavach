# Partner pilot playbook

On-prem pilot for Indian structured-credit integrations. This is the **first production-shaped path** after Milestone B: batch shadow ingest, governance console review, then optional sync enforce.

## Audience

| Role | Responsibility |
|---|---|
| Partner integration engineer | LOS → `EvaluateRequest` mapping, NDJSON export, field validation |
| Bank model risk / compliance | Shadow review, promotion to enforce, change-request approval (maker-checker) |
| Bank platform ops | Postgres, containers, IdP access tokens for Kavach (ADR-008), CronJob for batch |

## Pilot phases

### Phase 1 — Shadow batch (week 1)

1. Deploy pilot stack ([deploy/docker-compose.pilot.yml](../deploy/docker-compose.pilot.yml)) or bank VPC equivalent.
2. Map LOS export to [`partner/finance/credit_underwriting_v1_request.json`](../partner/finance/credit_underwriting_v1_request.json).
3. Validate against [`schemas/evaluate-request.schema.json`](../schemas/evaluate-request.schema.json).
4. Run `kavach-batch run` with `governance_mode: shadow` on the active model record. For a historical LOS export, pass the export's period as `--decision-from/--decision-to` (RFC 3339) so rows are not rejected for being older than ±300 s.
5. Review batch output NDJSON: `policy_decision`, `returned_decision`, `reason_codes`.
6. Confirm batch jobs appear in console **Governance → Batch jobs** (Postgres evidence store).

**Exit criteria:** Partner sample batch completes with &gt;99% row success; no unexpected `BLOCK`/`HUMAN_REVIEW` spikes vs business expectations.

### Phase 2 — Governance review (week 2)

1. Operators use governance console (responsive on tablet for field review).
2. Review active pack rules (`/policies`) and model posture (`/models`).
3. Exercise maker-checker: propose pack activation and model promotion, then approve them as a different principal on **Change requests** (`/changes`).
4. Review admin audit log (`/audit`).
5. Configure retention policy (`/retention`) per bank DPDP posture.

**Automated API path:**

```bash
export PILOT_API_URL=http://localhost:8080
export PILOT_TOKEN=...            # viewer access token (reads)
export PILOT_ACTOR_TOKEN=...      # admin token (proposes)
export PILOT_APPROVER_TOKEN=...   # change-approver token, a different person (approves)
export PILOT_ACTOR=<proposer sub> PILOT_APPROVER=<approver sub>   # for the audit check
./scripts/pilot-phase2.sh
# Local --insecure-dev only: PILOT_PRINCIPAL=viewer-1 PILOT_ACTOR=admin-1 PILOT_APPROVER=admin-2
```

**Exit criteria:** Audit log captures all mutations; retention settings persisted; principals mapped from IdP.

### Phase 3 — Sync enforce (optional, week 3+)

1. Promote model to `production` if vendor (`origin: vendor`) before enforce.
2. Switch model `governance_mode` to `enforce` with an `update_model` change request (proposed, then approved by a different person).
3. Enable HMAC v2 on HTTP evaluate (`KAVACH_HMAC_SECRET`; timestamp + nonce) for the scoring API path.
4. Keep Cedar RBAC on. Machine callers (LOS scoring) can use mTLS certificate principals (`--mtls-principal-san uri`) instead of tokens; see [INSTALL.md](INSTALL.md).

**Exit criteria:** Sync evaluate returns `policy_decision == returned_decision`; evidence chain verifies with `kavach-evidence verify`.

**Automated API path:**

```bash
export PILOT_API_URL=http://localhost:8080
export PILOT_ACTOR_TOKEN=...      # admin token (proposes)
export PILOT_APPROVER_TOKEN=...   # change-approver token (approves)
export PILOT_EVAL_TOKEN=...       # operator access token for /v1/evaluate
# export PILOT_HMAC_SECRET=...    # when HMAC v2 is enabled
./scripts/pilot-phase3.sh
```

## Quick start (Docker pilot)

```bash
cp deploy/pilot.env.example deploy/.env   # set POSTGRES_PASSWORD and KAVACH_OIDC_*
mkdir -p deploy/pilot-config
# deploy/pilot-config/jwks.json      — your IdP's JWKS
# deploy/pilot-config/entities.json  — Cedar users/groups (start from
#                                      crates/kavach-auth/policies/entities.example.json)
scripts/pilot-db-tls.sh                   # Postgres TLS (or use your bank's PKI, below)
scripts/pilot-api-tls.sh                  # API TLS: deploy/pilot-api-tls/ (or your PKI, below)
docker compose -f deploy/docker-compose.pilot.yml up --build -d
# First start creates the credit checkpoint signing key in the volume
# kavach-pilot-checkpoint-keys (service checkpoint-key-init) and prints its key
# id and public key for your verifiers' trusted keys. Back up that volume: if
# it is lost, the next start creates a new key (set a new
# KAVACH_CHECKPOINT_KEY_ID first so verifiers can tell the keys apart), and old
# checkpoints verify only if the old public key was kept. To print it again:
docker compose -f deploy/docker-compose.pilot.yml run --rm --entrypoint kavach-keys \
  checkpoint-key-init public-key --dir /var/lib/kavach/checkpoint-keys --kid kavach-checkpoint-1

# Health (Cedar + OIDC in the pilot stack; the API serves TLS only)
curl -s --cacert deploy/pilot-api-tls/ca.pem \
  -H "Authorization: Bearer ${PILOT_TOKEN}" https://localhost:8080/health

# Console (trust deploy/pilot-api-tls/ca.pem in the browser, or use your PKI)
open https://localhost:8080/

# One-shot batch shadow
docker compose -f deploy/docker-compose.pilot.yml --profile batch run --rm batch-shadow
```

**Database TLS.** The stack's Postgres serves TLS only and refuses plaintext; Kavach connects with `sslmode=verify-full` and the CA in `deploy/pilot-db-tls/ca.pem`. `scripts/pilot-db-tls.sh` creates a private CA, a certificate for the name `postgres` and its key, and deletes the CA key once the certificate is signed. With your bank's PKI instead, put `server.crt` (naming `postgres`), `server.key` and your CA certificate as `ca.pem` in `deploy/pilot-db-tls/`. Only the Postgres container receives the key.

**API TLS.** `kavach-api` starts hardened: it refuses to start (exit 78, listing every failed condition) while any relaxation is on or its listeners are plain HTTP, so the stack serves TLS on the HTTP and gRPC listeners. `scripts/pilot-api-tls.sh` creates a private CA (`ca.pem`, for clients) and a certificate and key naming `localhost`, `127.0.0.1`, `kavach-api` and `kavach-api-standby`; pass the name your clients use as extra arguments (`scripts/pilot-api-tls.sh deploy/pilot-api-tls DNS:kavach.bank.internal`). The CA key is deleted once the certificate is signed. With your bank's PKI instead, put `tls.crt`, `tls.key` (owner-only) and your CA certificate as `ca.pem` in `deploy/pilot-api-tls/`. The one-shot `api-tls-init` service copies them into a volume owned by the image's user; to rotate, replace the files and restart the stack. The image's healthcheck (`kavach-probe`) verifies the certificate with the same `ca.pem`. The phase scripts reach the stack with `PILOT_API_URL=https://localhost:8080 CURL_CA_BUNDLE=deploy/pilot-api-tls/ca.pem`.

## Quick start (source build, no Docker)

```bash
./scripts/pilot-phase1.sh

# Postgres-backed API (separate terminal) — then re-run with API check:
# export PILOT_API_URL=http://localhost:8080 PILOT_PRINCIPAL=admin-1
# ./scripts/pilot-phase1.sh
# Local development: example principals via the header, which needs --insecure-dev,
# no OIDC or mTLS principal source, a loopback listener (the default), and
# --allow-relaxed (kavach-api refuses every relaxation without it).
# Pilots use --oidc-issuer/--oidc-audience/--oidc-jwks-file instead (INSTALL.md).
export KAVACH_DATABASE_URL=postgres://kavach:change-me@localhost:5432/kavach
cargo run -p kavach-api -- \
  --pack packs/finance/v0.yaml \
  --model models/finance/credit-underwriting-v1.yaml \
  --evidence-store postgres \
  --access-control cedar \
  --cedar-policy crates/kavach-auth/policies/kavach.cedar \
  --cedar-entities crates/kavach-auth/policies/entities.example.json \
  --insecure-dev --allow-relaxed
```

## Deliverables checklist

- [ ] Partner field mapping document (internal — not in repo)
- [ ] NDJSON export job scheduled (CronJob / workflow)
- [ ] Postgres backups and retention policy agreed
- [ ] IdP group → Cedar principal mapping (`operators`, `admins`, `viewers`)
- [ ] Incident runbook: query `/v1/admin/incidents` by `correlation_id`
- [ ] Evidence export + `kavach-evidence verify` on a sample chain

## Artifacts in this repo

| Path | Purpose |
|---|---|
| [`partner/`](../partner/) | Production-shaped request + batch NDJSON samples |
| [`deploy/Dockerfile`](../deploy/Dockerfile) | Pilot container image |
| [`deploy/docker-compose.pilot.yml`](../deploy/docker-compose.pilot.yml) | Postgres + API + batch profile |
| [`scripts/pilot-phase1.sh`](../scripts/pilot-phase1.sh) | Phase 1 exit-criteria validator (schema + batch + report) |
| [`scripts/pilot-phase2.sh`](../scripts/pilot-phase2.sh) | Phase 2 governance API + maker-checker smoke |
| [`scripts/pilot-phase3.sh`](../scripts/pilot-phase3.sh) | Phase 3 sync enforce evaluate + decision parity |
| [`scripts/pilot-smoke.sh`](../scripts/pilot-smoke.sh) | CI/local batch smoke without Docker |
| [INSTALL.md](INSTALL.md) | Full on-prem install reference |
| [MILESTONE_B_EXIT.md](MILESTONE_B_EXIT.md) | Milestone B sign-off gate |

## Privacy and data handling

- Do not load production PAN, Aadhaar, phone, or account numbers into pilot NDJSON.
- Kavach stores `input_digest` in evidence, not raw `input` (ADR-001 §8).
- Erasure uses tombstone APIs — see retention admin routes in INSTALL.md.

## Availability

If Kavach is down, agent actions stop: they fail closed. Human operations through your own systems do not stop. That is the answer to "is Kavach a single point of failure?": for agent actions, yes, by design; for your business, no.

## Support escalation

1. **Batch row failures** — inspect output `error` field; check clock-skew on `decision_time` / `consent.timestamp`.
2. **Vendor enforce blocked** — promote model to `production` before enforce mode.
3. **Shadow sync incidents** — `GET /v1/admin/incidents` with `correlation_id` from LOS.

## Related

- [ADR-001 evaluate semantics](ADR-001-evaluate-semantics.md)
- [ADR-002 deployment architecture](ADR-002-deployment-architecture.md)
- [Partner payload README](../partner/README.md)
