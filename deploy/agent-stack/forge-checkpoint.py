"""TEST ONLY: the insider's rewrite, for the off-host checkpoint test.

Reads a real checkpoint and writes a second, validly signed checkpoint for
the same record with a different head hash: what someone holding the
checkpoint key produces after rewriting the chain. Kept copies are what make
this visible; the test writes it into the bucket under the first one's name
and expects the verifier to refuse the pair.

Usage: python3 -I forge-checkpoint.py <checkpoint.json> <seed file> <out.json>

The seed file holds the 32-byte Ed25519 seed as hex (the dev stack's
`kavach/keys/dev-checkpoint-1.ed25519`). Signing uses the `openssl` command;
the hash and canonical form come from conformance/kavach_verify.py.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance"))
import kavach_verify as kv  # noqa: E402

# PKCS #8 header of an Ed25519 private key (RFC 8410), before the 32-byte seed.
PKCS8_ED25519 = bytes.fromhex("302e020100300506032b657004220420")


def sign(seed: bytes, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        key = os.path.join(tmp, "key.der")
        msg = os.path.join(tmp, "msg")
        with open(key, "wb") as handle:
            handle.write(PKCS8_ED25519 + seed)
        os.chmod(key, 0o600)
        with open(msg, "wb") as handle:
            handle.write(message)
        return subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", key, "-keyform", "DER", "-rawin", "-in", msg],
            check=True,
            capture_output=True,
        ).stdout


def main(source: str, seed_file: str, out: str) -> None:
    with open(source, encoding="utf-8") as handle:
        checkpoint = json.loads(handle.read())
    with open(seed_file, encoding="utf-8") as handle:
        seed = bytes.fromhex(handle.read().strip())
    if len(seed) != 32:
        sys.exit("the seed must be 32 bytes of hex")
    payload = {k: v for k, v in checkpoint.items() if k not in ("hash", "sig")}
    # A different record at the same seq: a rewritten chain.
    payload["head_hash"] = hashlib.sha256(b"rewritten:" + payload["head_hash"].encode()).hexdigest()
    digest = hashlib.sha256(kv.CHECKPOINT_PREFIX + kv.jcs(payload)).hexdigest()
    forged = dict(payload, hash=digest, sig=sign(seed, kv.CHECKPOINT_SIG + digest.encode()).hex())
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(kv.jcs(forged).decode() + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
