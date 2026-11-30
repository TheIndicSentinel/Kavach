// Independent check of the P1.12 edge-case vectors (docs/CONFORMANCE.md).
// Every case states its expected result, accept or reject with a reason,
// and Rust and Python check the same files; this is the third reader.
//
//   node edge.mjs JCS-EDGE.json TOKEN-EDGE.json AUDIENCE.json
//
// Signatures, decryption and canonical form come from libraries Kavach does
// not use (jose, canonicalize). JSON.parse keeps the last of two members
// with the same name and rounds large integers silently, so Kavach's own
// rules (no duplicate names; numbers only safe integers, RFC 7493 §2.2) are
// applied by the small strict reader below, written for this check from the
// spec (docs/specs/evidence-bundle.md section 2.1), not from Kavach's code.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import canonicalize from "canonicalize";
import { compactDecrypt, compactVerify, importJWK } from "jose";

const MAX_SAFE = 2n ** 53n - 1n;

class Refused extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
  }
}

// Strict JSON: refuses duplicate member names (after unescaping) and any
// number that is not an integer of magnitude at most 2^53 - 1.
function strictParse(text) {
  let i = 0;
  const fail = (what) => {
    throw new Refused("syntax", `${what} at offset ${i}`);
  };
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) i += 1;
  };
  const lexeme = (re) => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (m) i = re.lastIndex;
    return m;
  };
  const STRING = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
  const string = () => {
    const m = lexeme(STRING);
    if (!m) fail("a malformed string");
    return JSON.parse(m[0]);
  };
  const number = () => {
    const m = lexeme(NUMBER);
    if (!m) fail("a malformed number");
    if (m[1] || m[2]) throw new Refused("number", `${m[0]} is not an integer`);
    const n = BigInt(m[0]);
    if (n > MAX_SAFE || n < -MAX_SAFE) {
      throw new Refused("number", `${m[0]} is outside the safe range`);
    }
    return Number(n);
  };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") return object();
    if (c === "[") return array();
    if (c === '"') return string();
    if (c === "-" || (c >= "0" && c <= "9")) return number();
    for (const [word, v] of [["true", true], ["false", false], ["null", null]]) {
      if (text.startsWith(word, i)) {
        i += word.length;
        return v;
      }
    }
    return fail("an unexpected character");
  };
  const object = () => {
    i += 1;
    const out = {};
    const seen = new Set();
    ws();
    if (text[i] === "}") {
      i += 1;
      return out;
    }
    for (;;) {
      ws();
      if (text[i] !== '"') fail("a missing member name");
      const name = string();
      if (seen.has(name)) {
        throw new Refused("duplicate", `duplicate member name ${JSON.stringify(name)}`);
      }
      seen.add(name);
      ws();
      if (text[i] !== ":") fail("a missing colon");
      i += 1;
      // defineProperty, so a member named __proto__ is kept as data.
      Object.defineProperty(out, name, {
        value: value(), enumerable: true, writable: true, configurable: true,
      });
      ws();
      if (text[i] === ",") { i += 1; continue; }
      if (text[i] === "}") { i += 1; return out; }
      fail("a missing comma or brace");
    }
  };
  const array = () => {
    i += 1;
    const out = [];
    ws();
    if (text[i] === "]") {
      i += 1;
      return out;
    }
    for (;;) {
      out.push(value());
      ws();
      if (text[i] === ",") { i += 1; continue; }
      if (text[i] === "]") { i += 1; return out; }
      fail("a missing comma or bracket");
    }
  };
  const v = value();
  ws();
  if (i !== text.length) fail("trailing text");
  return v;
}

const utf8 = new TextDecoder("utf-8", { fatal: true });
const read = (path) => strictParse(readFileSync(path, "utf8"));
let total = 0;
let failed = 0;

// One case: `run` returns on accept or throws Refused; the result must be
// the case's own (and, on accept, `same` must hold).
async function check(file, c, run, same = () => true) {
  total += 1;
  let got;
  try {
    const out = await run();
    got = same(out) ? "accept" : `accept with another result: ${JSON.stringify(out)}`;
  } catch (e) {
    got = e instanceof Refused ? `reject: ${e.reason}` : `reject: other (${e.message})`;
  }
  const want = c.expect === "accept" ? "accept" : `reject: ${c.reason}`;
  if (got === want) {
    console.log(`ok   ${file} ${c.name}: ${want}`);
  } else {
    failed += 1;
    console.log(`FAIL ${file} ${c.name}\n  expected: ${want}\n  node:     ${got}`);
  }
}

const [jcsPath, tokenPath, audiencePath] = process.argv.slice(2);
if (!audiencePath) {
  console.error("usage: node edge.mjs JCS-EDGE.json TOKEN-EDGE.json AUDIENCE.json");
  process.exit(2);
}

// canonicalize, with its refusal of a lone surrogate given a reason.
function canonical(value) {
  try {
    return canonicalize(value);
  } catch (e) {
    if (/surrogate/i.test(e.message)) throw new Refused("string", e.message);
    throw e;
  }
}

// 1. Canonical JSON edge cases.
for (const c of read(jcsPath).cases) {
  await check("jcs-edge", c, () => canonical(strictParse(c.input)), (out) => out === c.canonical);
}

// 2. Mandate tokens: signature (jose), strict and canonical payload, version.
const tokens = read(tokenPath);
const mandateKey = await importJWK(tokens.mandate_key, "EdDSA");
for (const c of tokens.cases) {
  await check("token-edge", c, async () => {
    const { payload, protectedHeader } = await compactVerify(c.token, mandateKey, {
      algorithms: ["EdDSA"],
    });
    if (protectedHeader.typ !== "kavach-mandate+jws") throw new Refused("typ", "unexpected typ");
    const text = utf8.decode(payload);
    const mandate = strictParse(text);
    if (canonical(mandate) !== text) throw new Refused("canonical", "the payload is not canonical");
    if (mandate.mv !== 1) throw new Refused("version", `unknown mandate version ${mandate.mv}`);
    return mandate.id;
  });
}

// 3. The credential of credential-v1.json, opened for each audience.
const audiences = read(audiencePath);
const credential = read(join(dirname(audiencePath), audiences.credential_vector));
const providerKey = await importJWK(credential.provider_jwk, "ECDH-ES");
const signingKey = await importJWK(credential.credential_signing_jwk, "EdDSA");
for (const c of audiences.cases) {
  await check("audience", c, async () => {
    const { plaintext } = await compactDecrypt(credential.token, providerKey, {
      keyManagementAlgorithms: ["ECDH-ES"],
      contentEncryptionAlgorithms: ["A256GCM"],
    });
    const { payload } = await compactVerify(utf8.decode(plaintext), signingKey, {
      algorithms: ["EdDSA"],
    });
    const claims = strictParse(utf8.decode(payload));
    if (claims.aud !== c.audience) throw new Refused("audience", "the credential is for another audience");
    if (!(claims.iat <= credential.verify_at && credential.verify_at < claims.exp)) {
      throw new Refused("time", "not valid at verify_at");
    }
    return claims.jti;
  });
}

console.log(`${total - failed} of ${total} edge cases have their expected result in Node`);
process.exit(failed === 0 && total > 0 ? 0 : 1);
