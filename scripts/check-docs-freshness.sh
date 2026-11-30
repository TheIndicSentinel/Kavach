#!/usr/bin/env bash
# Docs freshness (REMEDIATION_PLAN P1.8, MAINT-03). Two deterministic checks,
# run in CI on every pull request:
#   1. every crates/* directory is named in AGENTS.md (as `crates/<name>/`);
#   2. no ADR line says "not implemented" while a file path it names, in
#      backticks, exists in the repository.
# Usage: scripts/check-docs-freshness.sh [repo root]   (default: this repo)
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$root"
failed=0

for dir in crates/*/; do
  if ! grep -qF "\`$dir\`" AGENTS.md; then
    echo "FAIL: AGENTS.md does not name $dir"
    failed=1
  fi
done

# A path is a backticked token with a slash or a file extension.
while IFS=: read -r file line text; do
  while IFS= read -r path; do
    [[ -n $path ]] || continue
    if [[ -e $path ]]; then
      echo "FAIL: $file:$line says \"not implemented\" but names $path, which exists"
      failed=1
    fi
  done < <(printf '%s\n' "$text" | grep -oE '`[A-Za-z0-9_./-]+`' | tr -d '`' |
    grep -E '/|\.(rs|sql|sh|py|yml|yaml|json|toml|md|ts|tsx)$' || true)
done < <(grep -n -i "not implemented" docs/ADR-*.md /dev/null || true)

if [[ $failed -ne 0 ]]; then
  exit 1
fi
echo "docs freshness: every crate is in AGENTS.md; no ADR calls an existing file not implemented"
