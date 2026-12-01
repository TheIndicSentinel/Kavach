#!/usr/bin/env bash
# Kavach conformance in one command (REMEDIATION_PLAN P1.12). Runs the
# checks that already exist, each of which CI also runs on every code pull
# request; docs/CONFORMANCE.md lists them and what each one shows.
#
#   scripts/conformance.sh                 run everything this machine can
#   scripts/conformance.sh --require-all   a skipped check is a failure
#
# A check that needs a tool this machine lacks (Node packages, cvc5) is
# skipped and says how to get the tool; nothing is downloaded here. Exit 0
# when no check failed (and, with --require-all, none was skipped).
set -uo pipefail

require_all=0
case "${1:-}" in
  "") ;;
  --require-all) require_all=1 ;;
  *) echo "usage: scripts/conformance.sh [--require-all]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
summary=()
passed=0
failed=0
skipped=0

run() {
  local name=$1
  shift
  echo
  echo "== $name"
  if "$@"; then
    summary+=("pass     $name")
    passed=$((passed + 1))
  else
    summary+=("FAIL     $name")
    failed=$((failed + 1))
  fi
}

# A skipped check is never a pass: it is printed and counted as SKIPPED.
skip() {
  echo
  echo "== $1: SKIPPED ($2)"
  summary+=("SKIPPED  $1 ($2)")
  skipped=$((skipped + 1))
}

golden_vectors() {
  cargo test --locked -q -p kavach-ports --test jcs_vectors --test jcs_edge_vectors \
    --test checkpoint_vectors &&
    cargo test --locked -q -p kavach-mandate --test vectors --test token_edge_vectors &&
    cargo test --locked -q -p kavach-credential --test vectors --test audience_vectors &&
    cargo test --locked -q -p kavach-evidence-cli --test vector
}

# A subshell, so the cd stays inside it.
node_crosscheck() (
  cd scripts/jose-crosscheck &&
    node check.mjs ../../crates/kavach-credential/tests/vectors/credential-v1.json &&
    node jcs.mjs ../../crates/kavach-ports/tests/vectors/jcs-v1.json &&
    node edge.mjs ../../crates/kavach-ports/tests/vectors/jcs-edge-v1.json \
      ../../crates/kavach-mandate/tests/vectors/token-edge-v1.json \
      ../../crates/kavach-credential/tests/vectors/audience-v1.json &&
    node review.mjs ../../crates/kavach-evidence-cli/tests/vectors/bundle-v5-review \
      ../../crates/kavach-evidence-cli/tests/vectors/bundle-v2.keys.json
)

run "Golden vectors (Rust)" golden_vectors
run "Independent verifier (Python, standard library only)" \
  python3 -I -m unittest discover -s conformance
if command -v node >/dev/null && [[ -d scripts/jose-crosscheck/node_modules ]]; then
  run "Independent cross-check (Node: jose, canonicalize)" node_crosscheck
else
  skip "Independent cross-check (Node: jose, canonicalize)" \
    "Node packages not installed; CI runs it; to run it here: cd scripts/jose-crosscheck && npm ci --ignore-scripts"
fi
run "Attack catalogue (kavach-attacks)" cargo test --locked -q -p kavach-attacks
run "Simulation oracle (kavach-sim)" cargo test --locked -q -p kavach-sim oracle::
run "Port conformance suites (kavach-ports-testkit, in-memory and key adapters)" \
  cargo test --locked -q -p kavach-ports-testkit -p kavach-keys
cvc5=${CVC5:-$root/.tools/cvc5/bin/cvc5}
if [[ -x $cvc5 ]]; then
  run "Agent policy analysis (kavach-cedar-analysis, cvc5)" \
    env CVC5="$cvc5" cargo run --locked -q -p kavach-cedar-analysis
else
  skip "Agent policy analysis (kavach-cedar-analysis, cvc5)" \
    "cvc5 not installed; CI runs it"
  echo "   to run it here: scripts/fetch-cvc5.sh, or set CVC5"
fi

echo
echo "== Summary"
printf '%s\n' "${summary[@]}"
echo "$passed passed, $failed failed, $skipped skipped"
if [[ $failed -ne 0 ]]; then
  exit 1
fi
if [[ $require_all -eq 1 && $skipped -ne 0 ]]; then
  echo "a check was skipped and --require-all was given"
  exit 1
fi
