// Independent check of the human-review evidence vector (REMEDIATION_PLAN
// P1.14; docs/specs/evidence-bundle.md sections 4.1, 4.3 and 10.2), the
// third reader after Rust and Python:
//
//   node review.mjs BUNDLE-DIR KEYS.json
//
// For every record of records.jsonl it recomputes the hash from the spec
// (SHA-256 of "kavach-evidence-v2", the previous hash and the canonical
// payload, with canonicalize, RFC 8785), checks the chain link, and checks
// the Ed25519 signature over "kavach-agent-evidence-sig-v1:" and the hash
// with node:crypto. review_action_hash is hashed like any other member: the
// vector holds it on its two HUMAN_REVIEW records, and changing it must
// break the hash.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import canonicalize from "canonicalize";

const GENESIS = "0".repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;
const ACTION_HASH = /^sha256-action-v1:[0-9a-f]{64}$/;

const [dir, keysPath] = process.argv.slice(2);
if (!keysPath) {
  console.error("usage: node review.mjs BUNDLE-DIR KEYS.json");
  process.exit(2);
}

const keys = new Map(
  JSON.parse(readFileSync(keysPath, "utf8")).keys.map((k) => [
    k.kid,
    createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(k.public_key, "hex").toString("base64url") },
      format: "jwk",
    }),
  ]),
);

const hashOf = (record) => {
  const payload = { ...record };
  delete payload.hash;
  delete payload.sig;
  return createHash("sha256")
    .update("kavach-evidence-v2")
    .update(record.prev_hash, "ascii")
    .update(canonicalize(payload), "utf8")
    .digest("hex");
};

// Returns why the chain does not verify, or null.
function check(records) {
  let prev = GENESIS;
  for (const [i, r] of records.entries()) {
    const where = `record ${i + 1}`;
    if (r.prev_hash !== prev) return `${where}: does not link to the record before it`;
    if (!HEX64.test(r.hash) || hashOf(r) !== r.hash) return `${where}: hash does not match its content`;
    const key = keys.get(r.key_id);
    if (!key) return `${where}: unknown key ${r.key_id}`;
    const message = Buffer.from(`kavach-agent-evidence-sig-v1:${r.hash}`, "ascii");
    if (!verify(null, message, key, Buffer.from(r.sig, "hex"))) return `${where}: signature does not verify`;
    prev = r.hash;
  }
  return null;
}

const text = readFileSync(join(dir, "records.jsonl"), "utf8");
const records = text.trimEnd().split("\n").map((line) => JSON.parse(line));
let failed = 0;
const result = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed += 1;
};

const reviewed = records.filter((r) => "review_action_hash" in r);
result(
  reviewed.length === 2 &&
    reviewed.every((r) => r.policy_decision === "HUMAN_REVIEW" && ACTION_HASH.test(r.review_action_hash)) &&
    reviewed[0].returned_decision === "HUMAN_REVIEW" &&
    reviewed[1].returned_decision === "PASS",
  "review_action_hash is on the review and on the approved call, in the sha256-action-v1 form",
);
const verdict = check(records);
result(verdict === null, `every record's hash, link and signature verify${verdict ? `: ${verdict}` : ""}`);

const tampered = records.map((r) => ({ ...r }));
tampered[0].review_action_hash = tampered[0].review_action_hash.replace(/.$/, (c) => (c === "0" ? "1" : "0"));
result(check(tampered) !== null, "a changed review_action_hash no longer verifies");

console.log(`${3 - failed} of 3 human-review checks pass in Node`);
process.exit(failed === 0 ? 0 : 1);
