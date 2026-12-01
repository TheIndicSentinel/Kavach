# Conformance

One command runs every conformance check Kavach has:

```
scripts/conformance.sh                 # run everything this machine can
scripts/conformance.sh --require-all   # treat a skipped check as a failure
```

It adds no new test framework. It runs the checks that already exist, and CI runs each of them on every pull request that changes code. The script downloads nothing. If a check needs a tool this machine lacks, the script skips it and prints how to get the tool. A skipped check is never reported as a pass. It prints `SKIPPED (<why>)`, for example `SKIPPED (cvc5 not installed; CI runs it)`, and the summary counts it under skipped (`N passed, N failed, N skipped`). The script exits 0 when no check failed; with `--require-all`, a skipped check also counts as a failure. (REMEDIATION_PLAN P1.12.)

## What it runs

| Check | What it shows | CI job (every code PR) | Local run by `conformance.sh` |
|---|---|---|---|
| Golden vectors (Rust): `jcs-v1`, `jcs-edge-v1`, checkpoints, `mandate-v1`, `token-edge-v1`, `credential-v1`, `audience-v1`, evidence bundle | Kavach's own code produces and accepts exactly the published bytes, and refuses each edge case for its stated reason | Format, Clippy, Test | yes |
| Independent verifier (`conformance/`, Python standard library only) | A second implementation, written from `docs/specs/` alone, gets the same result on every vector | Independent verifier (Python, standard library only) | yes |
| Independent cross-check (`scripts/jose-crosscheck/`, Node: `jose`, `canonicalize`) | Third-party libraries Kavach does not use decrypt, verify and canonicalise the vectors the same way | Credential interop (independent jose) | yes, after `npm ci --ignore-scripts` in that folder; skipped otherwise |
| Attack catalogue (`kavach-attacks`) | Each catalogued attack is refused | Format, Clippy, Test | yes |
| Simulation oracle (`kavach-sim`, `oracle::`) | The oracle that judges simulated runs (modelled from the product's rules, not from Kavach's code) behaves as specified | Format, Clippy, Test | yes |
| Port conformance suites (`kavach-ports-testkit`, `kavach-keys`) | Every adapter of a port passes the same contract tests | Format, Clippy, Test, which also runs the Postgres-backed suites | in-memory and key adapters only; the Postgres-backed suites skip without `KAVACH_TEST_DATABASE_URL`, and the script does not start a database |
| Agent policy analysis (`kavach-cedar-analysis`, cvc5) | The agent policy properties hold for every input, not just the tested ones | Agent policy analysis (Cedar + cvc5) | if `CVC5` is set or `.tools/cvc5/bin/cvc5` exists (`scripts/fetch-cvc5.sh`); otherwise `SKIPPED (cvc5 not installed; CI runs it)` |

Run only in CI, never by the script: the SoftHSM suites and the HA shared-Postgres outage test, both in the "Format, Clippy, Test" job. The weekly acceptance gate also runs the attack catalogue against a running dev stack.

## Edge-case vectors

Each case states its expected result: **accept** (with the expected output) or **reject** (with a reason). Rust, Python and Node each read the same file and must get that result. If they disagree on a vector, that is a finding to report; nobody changes a verifier just to make the results match.

| File | Cases | Expected | Rust | Python | Node |
|---|---|---|---|---|---|
| `crates/kavach-ports/tests/vectors/jcs-edge-v1.json` | member order by UTF-16 code units (a non-BMP key sorts before U+FF61 and before U+E000); escapes in keys; no Unicode normalisation; ±(2^53−1) | accept, byte-exact | agree | agree | agree |
| same | 2^53, −2^53, 2^53+1, a nested 2^53, `1e400` | reject: `number` | agree | agree | agree |
| same | a lone high surrogate in a value, a lone low surrogate in a key | reject: `string` | agree | agree | agree |
| `crates/kavach-mandate/tests/vectors/token-edge-v1.json` | the root mandate of `mandate-v1` | accept | agree | agree | agree |
| same | `mv` is 2 | reject: `version` | agree | agree | agree |
| same | a member twice: same value, escaped name (`mv`), different value | reject: `duplicate` | agree | agree | agree |
| same | a ceiling of 2^53 and of −2^53 | reject: `number` | agree | agree | agree |
| `crates/kavach-credential/tests/vectors/audience-v1.json` | the credential of `credential-v1`, opened for its own audience | accept | agree | agree | agree |
| same | another provider; different case; a trailing space; a prefix; empty | reject: `audience` | agree | agree | agree |

Every token in `token-edge-v1` is genuinely signed, so only the rule a case names can refuse it. Each reader states its refusal in its own words, and each reader's test maps those words to the reason. For a lone high surrogate, for example, Rust (serde_json) says "unexpected end of hex escape", Python says "not valid Unicode" and Node says "Lone surrogate". The older vector files (`jcs-v1`, `mandate-v1`, `credential-v1`) are unchanged.

To check that the tests catch a wrong result, each reader was run locally against copies of the files with one reject case flipped to accept. Every reader failed on the flipped case.

## Human-review evidence vector

`crates/kavach-evidence-cli/tests/vectors/bundle-v5-review/` (REMEDIATION_PLAN P1.14; `docs/specs/evidence-bundle.md` §4.3 and §10.2) holds a HUMAN_REVIEW record, the approved call that follows it and an ordinary PASS, with their outcomes and a checkpoint. The first two carry `review_action_hash`; the third does not.

| Expected | Rust (`tests/vector.rs`) | Python (`conformance/test_kavach_verify.py`) | Node (`scripts/jose-crosscheck/review.mjs`) |
|---|---|---|---|
| accept: every record's hash, link and signature verify, with no `outcome_missing` or `outcome_unknown` finding | agree | agree | agree (hash, link and signature; Node does not check outcomes) |
| reject: the same bundle with one `review_action_hash` changed | agree | agree | agree |

The older bundle vectors (`bundle-v1` to `bundle-v5`) are unchanged.

## Not yet covered

- **A token signed by a retired key.** Only evidence-bundle keys can be retired: they have a validity window (`KeyValidity` in `kavach-ports/src/bundle_verify.rs`, and `Key` in `conformance/kavach_verify.py`), and the Rust evidence verifier tests it (`crates/kavach-evidence-cli/tests/verify.rs`); no vector or Python test covers it yet. Mandate tokens and credentials have no retirement. `previous_mandate_keys` only lists keys that are still accepted for verification. This vector waits until token-key retirement exists.
- **Mandate status** (live or revoked) is held in Kavach's store, not in the token, so no vector can cover it.
