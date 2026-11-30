# Kavach specifications

Normative definitions of what Kavach writes and what a verifier must check, written so that someone can implement a verifier **without reading the Rust code**.

| Spec | Defines | Test vectors |
|---|---|---|
| [evidence-bundle.md](evidence-bundle.md) | The evidence chain: records and their kinds, outcomes, checkpoints, the bundle manifest, and how to verify them | `crates/kavach-evidence-cli/tests/vectors/` (`bundle-v1`, `bundle-v2`, `bundle-v2-digest`, `bundle-v3`), `crates/kavach-ports/tests/vectors/` (`checkpoint-v1.json`, `jcs-v1.json`) |
| [credential-format.md](credential-format.md) | The resource credential a provider receives and what it must check | `crates/kavach-credential/tests/vectors/credential-v1.json` |
| [mandate-and-sor-event.md](mandate-and-sor-event.md) | The Task Mandate and the system-of-record event tokens, delegation narrowing, revocation by event | `crates/kavach-mandate/tests/vectors/mandate-v1.json` |

## Conventions
- **MUST, MUST NOT, SHOULD, MAY** are used as in RFC 2119.
- JSON is RFC 8259, UTF-8, without a byte-order mark. **Canonical JSON** is RFC 8785 (JCS).
- **Hex** is lowercase, with no prefix. **Base64url** is RFC 4648 §5 without padding.
- **Times** are RFC 3339 in UTC with a `Z` suffix.
- Signatures are **Ed25519** (RFC 8032, the pure algorithm, not Ed25519ph).

## Canonical form
Stated once here, and binding on every spec above:

| Rule | Enforced in | Tested by |
|---|---|---|
| Every signed object is RFC 8785 (JCS) canonical JSON | `kavach_ports::jcs::to_vec` for every signed payload (evidence records, checkpoints, bundle manifests, credentials, system-of-record events); `kavach-jws` refuses a token whose header or payload bytes are not already canonical | `kavach-ports` `jcs::tests::matches_the_canonicaliser_for_everything_else`; `kavach-mandate` `tampered_or_non_canonical_tokens_are_rejected`; vector `crates/kavach-ports/tests/vectors/jcs-v1.json` |
| Numbers are integers of magnitude at most 2^53 − 1; anything else is not signed | `kavach_ports::jcs` (`MAX_SAFE_INTEGER`); the Python verifier (`MAX_SAFE`) | `jcs::tests::integers_within_the_safe_range_are_canonical`, `jcs::tests::other_numbers_are_refused_wherever_they_are`; `conformance/test_kavach_verify.py` `test_fractional_number_in_a_record` |
| A repeated member name is refused | `verify-bundle` reads every bundle file with a no-duplicates check (`kavach-evidence-cli/src/verify.rs`); the Python verifier; a JWS token with one fails the canonical-bytes check above | `kavach-evidence-cli/tests/vector.rs` `a_repeated_member_name_is_refused`; `conformance/test_kavach_verify.py` (duplicate member name) |
| An unknown version or record kind is refused, never skipped | Bundle manifests (`kavach-ports/src/bundle.rs`), checkpoints (`checkpoint.rs`), mandates (`kavach-domain/src/mandate.rs`), record kinds in `verify-bundle`; the same in the Python verifier | `bundle::tests::tampered_or_malformed_manifests_are_refused` (version 6), `checkpoint::tests::tampered_checkpoints_are_refused`, `vector.rs` `an_unknown_kind_or_a_revocation_in_format_1_is_refused`; `test_unknown_record_kind_is_refused_not_skipped`, the mandate `"mv": 2` case |

The cross-language vectors still missing, and one command that runs every check here, are REMEDIATION_PLAN P1.12.

## Versions and extension
A format carries its own version. A verifier MUST refuse a version it does not know. A record **kind** that a verifier does not know is refused, never skipped. A new kind is added to the registry in the evidence-bundle spec with a format version, so an old verifier fails on a new bundle rather than misreading it.

## Conformance
An implementation conforms when it passes the vectors named above and refuses what the spec says to refuse. [`conformance/`](../../conformance/README.md) holds an independent verifier, written from these documents alone and run in CI on every pull request. A discrepancy between it and the Rust implementation is a bug in one of them or in the spec text, and is fixed in the spec first.

## Status
Pre-alpha. These specs describe `0.1.0-alpha.1`. They are not a security assessment, and a conforming verifier proves only what [SECURITY_PROPERTIES.md](../SECURITY_PROPERTIES.md) says an evidence check proves.
