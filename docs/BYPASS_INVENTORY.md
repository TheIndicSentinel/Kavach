# Bypass Inventory

Every known way to get around a guarantee in [SECURITY_PROPERTIES.md](SECURITY_PROPERTIES.md): who can do it, what it switches off, and how anyone would notice. A guarantee is only as strong as its weakest bypass. This list is updated in the same pull request as any change that adds, removes or narrows one ([PRD](PRD.md) NFR-6).

The bypasses fall into four groups:

- **Switches:** options that turn a check off on purpose, for development or recovery.
- **Absent options:** a guarantee marked *Conditional* that was never configured.
- **Privileged roles:** people or systems that sit below Kavach.
- **Paths around Kavach:** actions that never pass through it.

## 1. Switches

| Switch | What it switches off | Who can use it | How it shows | Guard |
|---|---|---|---|---|
| `kavach-api --insecure-dev` | See the next table: one flag, several relaxations | Whoever starts the API | Startup warnings in the log, one per relaxation, and the list of them in one `relaxations=` warning. Afterwards: `/v1/runtime` (`insecure_dev`, `relaxations`), the metrics `kavach_insecure_dev` and `kavach_relaxation_active{relaxation}` (every name below, 0 or 1), and the alerts `KavachInsecureDevActive` and `KavachRelaxationActive` (both critical) | Off by default, and refused at startup unless `--allow-relaxed` is also given. The production image and the pilot compose stack never pass either. Only the development isolation stack (`deploy/agent-stack`) does. Development keys (`dev-…`) are refused without it, and dev-signed evidence fails the offline verifier |
| `kavach-batch --insecure-dev` | A weaker Postgres `sslmode`, when the URL also asks for it | Whoever runs the batch | Startup warning, and a warning when the run ends naming what it used (`insecure_dev`, `weaker_database_tls`) | Off by default; the flag alone downgrades nothing |
| `kavach-evidence export --allow-plaintext-database` | Postgres TLS for the export connection, when the URL also asks for it | Whoever runs the export | When the URL asks for a weaker mode and the flag allows it: `relaxations used: weaker_database_tls` on standard output and a `WARNING` on standard error, and `relaxations` in `kavach evidence export`'s JSON. **Not** recorded in the bundle (that would change the format) | The flag alone downgrades nothing |
| `kavach-evidence export --allow-write-role` | The refusal to export as a role that can write evidence | Whoever runs the export | When the role can write: `relaxations used: allow_write_role` and a `WARNING`, as above. **Not** recorded in the bundle | Default refuses. `kavach_auditor` is the intended role |
| `kavach-evidence verify-bundle --allow-warnings` | Exit 2 for an unsigned bundle, uncovered records, no kept checkpoint compared, or allows without a final outcome | Whoever verifies | The report still lists every warning first, under what is *not* protected | Default fails closed (exit 2). Hard failures (exit 1) cannot be allowed |
| `verify_dev_chain` (library) | The refusal of development-signed evidence | Code that calls it by name | The function name | `verify_chain`, which every command uses, refuses dev keys |
| `--bootstrap-pack` (API) | The runtime pointer check for the pack path and bytes at startup | Whoever starts the API | Audited (`startup_baseline_*` / bootstrap events) | Re-pins path and digest only. Status and mode never change without a change request |
| `--bootstrap-model` (API, batch) | The runtime pointer check for the model file path and digest | Whoever starts the API or batch | Audited | Never changes status or governance mode |
| `allow_downgrade` on `activate_model` | The refusal to activate a lower model version | A proposer | Part of the change digest the approver must echo | Needs a second principal to approve |

### What `kavach-api --insecure-dev` relaxes

| Relaxation | Normally |
|---|---|
| The self-asserted `X-Kavach-Principal` header is accepted, including as an approver of change requests, but only when no OIDC or mTLS principal source is configured, and only on loopback listeners: with any listener off loopback the process refuses to start, even with `--allow-relaxed` (`kavach dev up` refuses the header on every listener, so this applies only to `kavach-api` started with the flag directly) | Principals come only from a verified token or client certificate; approvals need an OIDC user token |
| `--access-control none` is allowed: every request passes. Only on loopback listeners: with any listener off loopback the process refuses to start, even with `--allow-relaxed` | Refused at startup |
| Cedar access control may run with no authenticated principal source | Refused at startup |
| Memory stores for mandates, replay and agent evidence | Agent surfaces refuse to start without Postgres |
| The system clock is declared synced for agent decisions; a test clock is allowed | Trusted time comes from the kernel's sync status, and startup fails if that is unreadable |
| A development clock (`kavach dev up --at` / `--clock`, the `dev_clock` setting), and with `--clock` the endpoint `POST /v1/dev/clock` that moves it forward. Refused unless every signing key is a `dev-` key; the endpoint needs the operator token and every move is audited (`dev_clock_set`) | Trusted time comes from the kernel; there is no way to set it. Evidence written under a dev clock says `time_sync: dev_fixed`, and the verifiers refuse it without `--dev` |
| The agent tool registry may be unsigned | A `tool`-role signature is required |
| Development keys (`dev-…`) for mandates, evidence, checkpoints, credentials and SoR issuers | Refused at startup |
| A test-double credential broker | Refused at startup |
| A weaker Postgres `sslmode`, when the URL also asks for it | `verify-full` only |
| The in-memory evidence store (`--evidence-store memory`): evidence is lost on restart and is not shared between instances | Postgres |
| Console sign-in (ADR-018) with a plain-HTTP redirect URI on a loopback host (`http://localhost`, `127.0.0.1` or `[::1]`, any port; any other plain-HTTP host is still refused), and plain-HTTP IdP endpoints and discovery (such as the OIDC test double, `cargo run -p kavach-api --example oidc_double`). Reported as `insecure_dev` | `--console-redirect-uri` must be `https://<host>/auth/callback` and every IdP endpoint HTTPS without userinfo: refused at startup |
| The console's pasted-token sign-in: `GET /auth/config` answers `pasted_token_allowed: true` only when console sign-in is **not** configured and the flag is on, and the console then offers a field for an access token, which it keeps in the page's memory. With console sign-in configured it answers `false` even under the flag. Reported as `insecure_dev` | `pasted_token_allowed: false`; the console signs in only through the server (ADR-018) |
| `kavach-api` started **with** `--allow-relaxed` (`KAVACH_ALLOW_RELAXED`; off by default since P1.1) | Without the flag (the default) the process refuses to start while any relaxation above is active, the API listener is plain (no TLS), the TLS key, the subject-pseudonym key or the HSM PIN file is readable by group or others (or the platform cannot verify file modes), a provider endpoint is plain HTTP (no loopback exception) or carries userinfo, a query or a fragment, the console client secret file (`--console-client-secret-file`) is readable by group or others, and it does not mount `POST /v1/dev/clock`. Because `insecure_dev` is refused, so are the console's pasted-token sign-in and a plain-HTTP redirect URI. It prints every failed condition at once and exits 78 |

**Names.** The relaxations above are reported by these names, a fixed set (`kavach_api::relaxations::Relaxation`): `insecure_dev`, `access_control_none`, `principal_header`, `weaker_database_tls`, `memory_agent_stores`, `test_clock`, `dev_clock`, `system_clock_declared_synced`, `unsigned_tool_registry`, `dev_keys`, `test_double_broker`, `memory_evidence_store`. A test fails if one is missing from this file, from `docs/openapi.yaml` or from the metrics.

**Hardening is the default** (P1.1): `kavach-api` refuses every relaxation above unless it is started with `--allow-relaxed` (`KAVACH_ALLOW_RELAXED`), the one switch that turns refusal back into reporting, for development only. `--require-hardening` (`KAVACH_REQUIRE_HARDENING`) is still accepted, changes nothing, and cannot be combined with `--allow-relaxed`. It applies to `kavach-api` only; `kavach-batch` follows in its own change. It also closes the risk accepted in the privacy review of 2026-10-15 (a plain-HTTP provider endpoint was only a startup warning): every plain-HTTP provider is refused, with no loopback exception. The refusal names scheme, host and port only, never userinfo, path or query. `/v1/runtime` reports `require_hardening` (`true` unless `--allow-relaxed`). The HMAC secret is an inline value, not a file, so it has no file-mode check; it is only length-checked.

**The loopback rule** holds whatever the flags, `--allow-relaxed` included: while a request path without a verified principal is on (`principal_header`, `access_control_none`), every listener the process binds (operator, gRPC, and with a data plane the agent and system-of-record listeners) must be loopback (`127.0.0.1`, `::1`); otherwise it refuses to start with exit 78 and names the relaxation and the address. The listeners default to loopback.

**Gap** (remaining): the export flags are visible in the command's output only, not in the bundle, whose format does not record how it was exported.

## 2. Absent options

A *Conditional* guarantee does not hold at all until its option is configured. Kavach refuses to start in some of these cases; in the others the guarantee is simply missing.

| Not configured | Guarantee missing | Refused at startup? |
|---|---|---|
| OIDC (`--oidc-*`) and mTLS principals (`--mtls-principal-san`) | Authenticated API principals | Yes, with Cedar access control (outside `--insecure-dev`) |
| `--pack-signers` | Pack and model authenticity: a digest proves "same bytes", not "approved by a signer" | No |
| `--pack-sha256` in memory mode | Pack integrity at restart | No |
| `--hmac-secret` | Replay protection for signed `/v1/evaluate` requests | No (tokens still authenticate) |
| Separate database roles (owner migrates, API runs as `kavach_runtime`) | The application cannot rewrite evidence, audit or governance history | No: a single-role deployment gives the application owner rights |
| Checkpoints copied off-host, and trusted keys and the export key kept away from the deployment | Detection of truncation and full rewrites by someone holding the database and the keys | No: it is an operator procedure |
| Postgres mode | Governed model state, the runtime pointer, durable evidence | Agent surfaces: yes. Decision Governance: no (memory mode is for development) |
| `hostssl`-only `pg_hba.conf` on a Postgres you run | Other clients cannot connect in plaintext | No: a server setting. The bundled stacks set it |
| Console sign-in (`--console-client-id` and its settings, ADR-018) | Browser sign-in with server-kept tokens: without it the console cannot sign in outside `--insecure-dev` (where it falls back to a pasted token, above). No other guarantee depends on it, and with it off no listener reads the session cookie | No: it is off unless configured. A partial configuration is refused |

## 3. Privileged roles

These sit below Kavach. Kavach can make their actions detectable, but cannot prevent them.

| Role | Can | Detected by |
|---|---|---|
| Database owner or superuser | Rewrite or delete evidence, audit, change-request and pointer rows; drop the triggers that make them append-only | Agent evidence: an export verified against a checkpoint kept off-host. v1 evidence, audit, change requests and the pointer row: **nothing yet** (signed governance events are planned, P1) |
| Holder of the signing keys | Sign mandates, credentials, evidence and checkpoints that verify | Only a checkpoint or bundle kept off-host from before the key was misused. Keys in files (the default) can be copied by whoever can read them; keys listed in `--hsm-keys` cannot leave the HSM, but anyone who can log in to the token (the PIN file) can still have it sign. Keep the PIN file as protected as a key file |
| Identity-provider administrator | Create identities, put them in groups (including `change-approvers`), give one person two accounts | The IdP's own audit. Kavach records the authenticated identity of every proposer and approver |
| Root on the API host | Read keys, change memory, change the kernel clock, replace the binary | Nothing inside Kavach. Host hardening and a KMS/HSM are the controls |
| Root on the Docker host or cluster | Change networks so that an agent reaches more than the gateway | The isolation probe, which runs in CI on the development stack only, not continuously in a deployment |
| Whoever controls the signed tool registry or packs (`tool`, pack and model signer roles) | Widen what agents may call, or change policy | The signature is required; the registry digest is in every decision's `policy_versions` |

## 4. Paths around Kavach

| Path | Effect | Control |
|---|---|---|
| An allow whose outcome cannot be written (the evidence store fails after the send) | For up to five minutes (plus one reconciler pass) the allow has no outcome: it is reported missing and a retry is answered "in flight". After that the reconciler records `unknown` (F7); nothing is sent again at any point | The outcome write is retried; `KavachOutcomeWriteFailures` (critical) fires at the first failure; the reconciler's `kavach_outcome_reconcile_last_pass_timestamp_seconds` shows it is running. An allow older than the 7-day lookback is not recorded by the reconciler: `kavach_allows_without_outcome_beyond_lookback` and `KavachAllowWithoutOutcome` show it and the verifier reports it as `outcome_missing`. Not covered: a reconciler that is not running (the allow stays missing until it is) |
| A resource the agent reaches without the gateway | No guarantee applies | Network isolation (ADR-007): the agent's only route is the gateway's agent listener. This is a deployment property |
| A provider that accepts its own long-lived token | The credential-accepting backend guarantees do not apply. The gateway holds the provider token | Network isolation; keep provider tokens out of agent containers |
| A system of record with a valid issuer key | Issues mandates within its templates | Templates, passports and consent records bound the scope. Freshness and the replay guard bound reuse |
| An agent token stolen before it expires | Acts as that agent until `exp` | Short token lifetimes at the IdP. No revocation before expiry (certificate-bound tokens, RFC 8705, planned) |
| A client certificate that was not revoked | Connects until it expires | No CRL or OCSP checking. Issue short-lived certificates |
| A JSON object whose first key is `$serde_json::private::RawValue`, in a field that takes free-form JSON | serde_json, with the `raw_value` feature that axum and sqlx switch on, reads the key's value as a string of JSON and parses that instead, so Kavach would see a different structure from a WAF, a log or another parser | **Closed:** `/v1/evaluate`, `/v1/authorize`, `/v1/tools/{tool}` and change proposals refuse any body that uses the key, anywhere, escaped forms included (400; nothing evaluated or recorded). Canonical JSON refuses it too. Fixed-shape bodies refuse unknown fields, where the key has no special meaning |
| An identifier the detectors do not see, in a tool parameter | It reaches the decision record and the provider. Detected today: mobile numbers, Aadhaar, PAN and runs of 9 or more digits, written with any Unicode decimal digit (general category Nd: the digit block of every script in Unicode 17.0, the toolchain's version, scripts mixed freely) and through separators. Reference-only fields also refuse more than 8 digits in total. **Not detected:** identifiers spelt out in words ("nine eight seven…"), written with numeric characters that are not decimal digits (superscripts, subscripts, circled or parenthesised numbers, Roman numerals), encoded (base64, hex of the digits, a cipher), split across several parameters, and UPI IDs, IFSC codes and account-number formats (detectors planned, PRD FR-5) | Parameters are allowlists, integers or reference-only, never free text, which leaves little room to encode. The registry is signed, so a tool cannot add a free-text field without a `tool`-role signature |

## Keeping this list honest

- A new flag or option that weakens a check needs a row here in the same pull request.
- A switch must show up somewhere: a startup warning at least, and an audit event when it changes governed state.
- A switch that cannot be seen once the process is running, or not at all, is listed as a gap. The API's relaxations are a fixed list in code (`Relaxation::ALL`); a new one is added there, to the OpenAPI enum and to this file in the same pull request, and a test checks that the three agree.
