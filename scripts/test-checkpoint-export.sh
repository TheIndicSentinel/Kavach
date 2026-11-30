#!/bin/bash
# CI test of the off-host checkpoint copy (P1.11, ADR-005 §13), on the
# isolation stack after its probe and evidence export have run
# (.github/workflows/isolation.yml). Development stack only: it truncates
# the stack's evidence chain as the database owner.
#
# What it proves, in order:
#   1. checkpoint-export and checkpoint-upload copy the running API's
#      checkpoints into a bucket with object lock; a bundle exported as the
#      auditor verifies against every fetched version (exit 0).
#   2. The upload credential is write-only: it cannot list, read, delete,
#      or change retention, versioning or lifecycle. The read credential
#      cannot write or delete.
#   3. A write is create-only: a put with If-None-Match on an existing name
#      gets 412, and the uploader logs it and moves on.
#   4. Object lock holds: even the store's root user cannot delete a
#      version or shorten its retention.
#   5. A second version under one name (a rewritten checkpoint written
#      without the condition) is fetched with the first, and verification
#      fails: two different checkpoints for one record.
#   6. Truncation: as the database owner, delete the chain's tail and the
#      checkpoints above it. Without kept copies the export still verifies;
#      against the kept copies it fails: records were removed.
#
# Run from anywhere; needs the stack up (see docker-compose.yml) and
# python3 and openssl on the host.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/deploy/agent-stack"

dc() { docker compose --profile offhost "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }
step() { echo; echo "== $*"; }

store=http://172.30.20.44:9000
bucket=kavach-checkpoints
chain=default/0/
writer=(-e AWS_ACCESS_KEY_ID=kavach-checkpoint-writer -e AWS_SECRET_ACCESS_KEY=kavach-dev-checkpoint-writer)
reader=(-e AWS_ACCESS_KEY_ID=kavach-checkpoint-reader -e AWS_SECRET_ACCESS_KEY=kavach-dev-checkpoint-reader)
admin=(-e AWS_ACCESS_KEY_ID=kavach-dev-store-root -e AWS_SECRET_ACCESS_KEY=kavach-dev-store-root-password)

# s3 <who> <s3api args...>: one AWS CLI call as writer, reader or admin.
s3() {
  local -n creds=$1
  shift
  dc run --rm -T --no-deps "${creds[@]}" s3-client --endpoint-url "$store" s3api "$@"
}
# refused <who> <what> <s3api args...>: the call must fail as not allowed.
refused() {
  local who=$1 what=$2 out
  shift 2
  if out=$(s3 "$who" "$@" 2>&1); then
    fail "$who could $what"
  fi
  [[ $out == *AccessDenied* || $out == *Forbidden* || $out == *"(403)"* ]] \
    || fail "$who $what: expected access denied, got: $out"
  pass "$who cannot $what"
}
fetch() {
  dc run --rm -T --no-deps "${reader[@]}" --entrypoint bash s3-client \
    /usr/local/bin/fetch-kept-checkpoints.sh --bucket "$bucket" --endpoint-url "$store" --out "/offhost/$1"
}
auditor() { dc run --rm -T --no-deps offhost-auditor "$1"; }
# The jobs run as uid 10001 and their files are not the runner's: read and
# copy them from a container running as that uid.
as_jobs() { dc run --rm -T --no-deps --entrypoint "$1" s3-client "${@:2}"; }
newest_kept() { ls "bundle/offhost/$1" | sort | tail -n 1; }

mkdir -p bundle/offhost/outbox bundle/offhost/metrics
chmod 777 bundle/offhost bundle/offhost/outbox bundle/offhost/metrics

step "1. the object store, the export and the upload"
dc up -d object-store
dc run --rm -T --no-deps object-store-setup
dc up -d --no-deps checkpoint-export checkpoint-upload

# Wait until the database's newest checkpoint is in the bucket.
latest=
for attempt in $(seq 1 60); do
  latest=$(auditor 'kavach-evidence checkpoints --latest' 2>/dev/null \
    | sed -n 's/.*"hash":"\([0-9a-f]\{64\}\)".*/\1/p')
  if [[ -n $latest ]] && s3 reader list-object-versions --bucket "$bucket" --prefix "$chain" \
    --query 'Versions[].Key' --output text 2>/dev/null | tr '\t' '\n' | grep -q -- "-$latest.json$"; then
    break
  fi
  [[ $attempt -lt 60 ]] || { dc logs --no-color checkpoint-export checkpoint-upload; fail "the newest checkpoint never reached the bucket"; }
  sleep 2
done
pass "the newest checkpoint ($latest) is in the bucket"
for metric in export offhost; do
  as_jobs cat "/offhost/metrics/kavach_checkpoint_${metric}.prom" \
    | grep -Eq "^kavach_checkpoint_${metric}_last_success_timestamp_seconds [0-9]+$" \
    || fail "no $metric metric written"
done
pass "both jobs wrote their last-success metric"

# The newest checkpoint may follow the records by a few seconds: retry a
# result of 2 (records after the newest kept checkpoint) a few times.
for attempt in $(seq 1 10); do
  clean=kept-clean-$attempt bundle=bundle-clean-$attempt
  fetch "$clean"
  status=0
  auditor "kavach-evidence export --out /offhost/$bundle --key-dir /auditor --key-id dev-export-1 >/dev/null &&
    kavach-evidence verify-bundle /offhost/$bundle --keys /auditor/trusted-keys.json --dev \
      --kept-checkpoints /offhost/$clean" > bundle/offhost/report-clean.txt || status=$?
  cat bundle/offhost/report-clean.txt
  [[ $status -eq 2 && $attempt -lt 10 ]] || break
  sleep 5
done
[[ $status -eq 0 ]] || fail "the bundle did not verify against the kept checkpoints (exit $status)"
# One kept checkpoint reads "kept checkpoint: matches at record N"; more
# read "kept checkpoints: K, the newest matches record N".
grep -Eq '^  kept checkpoints?: (matches at record|[1-9][0-9]*, the newest matches record) [1-9]' \
  bundle/offhost/report-clean.txt || fail "the report names no kept checkpoint that matches"
pass "the bundle verifies against every kept checkpoint (exit 0)"

step "2. the upload credential is write-only; the fetch credential is read-only"
key="$chain$(newest_kept "$clean" | sed 's/\.[^.]*\.json$/.json/')"
version=$(newest_kept "$clean" | sed 's/^.*-[0-9a-f]\{64\}\.\(.*\)\.json$/\1/')
refused writer "list objects" list-objects-v2 --bucket "$bucket"
refused writer "list versions" list-object-versions --bucket "$bucket"
refused writer "read an object" get-object --bucket "$bucket" --key "$key" /tmp/out
refused writer "read a version" get-object --bucket "$bucket" --key "$key" --version-id "$version" /tmp/out
refused writer "read metadata" head-object --bucket "$bucket" --key "$key"
refused writer "delete an object" delete-object --bucket "$bucket" --key "$key"
refused writer "delete a version" delete-object --bucket "$bucket" --key "$key" --version-id "$version"
refused writer "change an object's retention" put-object-retention --bucket "$bucket" --key "$key" \
  --version-id "$version" --retention Mode=GOVERNANCE,RetainUntilDate=2030-01-01T00:00:00Z
refused writer "set a legal hold" put-object-legal-hold --bucket "$bucket" --key "$key" \
  --version-id "$version" --legal-hold Status=OFF
refused writer "change the bucket's retention" put-object-lock-configuration --bucket "$bucket" \
  --object-lock-configuration 'ObjectLockEnabled=Enabled,Rule={DefaultRetention={Mode=GOVERNANCE,Days=1}}'
refused writer "suspend versioning" put-bucket-versioning --bucket "$bucket" \
  --versioning-configuration Status=Suspended
refused writer "set a lifecycle" put-bucket-lifecycle-configuration --bucket "$bucket" \
  --lifecycle-configuration '{"Rules":[{"ID":"x","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":1}}]}'
echo '{}' > bundle/offhost/probe.json
refused reader "write an object" put-object --bucket "$bucket" --key "${chain}probe.json" --body /offhost/probe.json
refused reader "delete a version" delete-object --bucket "$bucket" --key "$key" --version-id "$version"

step "3. writes are create-only"
if out=$(s3 writer put-object --bucket "$bucket" --key "$key" --body /offhost/probe.json --if-none-match '*' 2>&1); then
  fail "a create-only put replaced $key"
fi
[[ $out == *PreconditionFailed* ]] || fail "expected PreconditionFailed, got: $out"
pass "a create-only put on an existing name is refused (412)"
# The uploader meets the same: it logs and drops the copy, without renaming.
as_jobs cp "/offhost/$clean/$(newest_kept "$clean")" "/offhost/outbox/$key"
for attempt in $(seq 1 30); do
  as_jobs test -e "/offhost/outbox/$key" || break
  [[ $attempt -lt 30 ]] || fail "the uploader did not take the replayed checkpoint"
  sleep 1
done
dc logs --no-color checkpoint-upload | grep -q "already in the bucket, not replaced: $key" \
  || fail "the uploader did not log the existing object"
pass "the uploader logs an existing object and moves on"

step "4. object lock (compliance) holds against the store's root user"
if out=$(s3 admin delete-object --bucket "$bucket" --key "$key" --version-id "$version" 2>&1); then
  fail "the root user deleted a locked version"
fi
pass "the root user cannot delete a locked version"
if out=$(s3 admin put-object-retention --bucket "$bucket" --key "$key" --version-id "$version" \
  --retention "Mode=COMPLIANCE,RetainUntilDate=$(date -u -d '+1 minute' +%Y-%m-%dT%H:%M:%SZ)" 2>&1); then
  fail "the root user shortened a compliance retention"
fi
pass "the root user cannot shorten a compliance retention"

step "5. a second version under one name fails verification"
seed=bundle/kavach/keys/dev-checkpoint-1.ed25519
seed_copy=$(mktemp)
cat "$seed" > "$seed_copy" 2>/dev/null || sudo -n cat "$seed" > "$seed_copy"
python3 -I "$root/deploy/agent-stack/forge-checkpoint.py" \
  "bundle/offhost/$clean/$(newest_kept "$clean")" "$seed_copy" bundle/offhost/forged.json
rm -f "$seed_copy"
# Without the condition, as someone holding the upload credential could.
s3 writer put-object --bucket "$bucket" --key "$key" --body /offhost/forged.json > /dev/null
fetch kept-fork
[[ $(ls bundle/offhost/kept-fork | grep -c "^$(basename "$key" .json)\.") -eq 2 ]] \
  || fail "the fetch did not return both versions of $key"
pass "the fetch returns both versions of $key"
status=0
auditor "kavach-evidence verify-bundle /offhost/$bundle --keys /auditor/trusted-keys.json --dev \
  --kept-checkpoints /offhost/kept-fork" > bundle/offhost/report-fork.txt 2>&1 || status=$?
cat bundle/offhost/report-fork.txt
[[ $status -eq 1 ]] || fail "a forked kept set verified (exit $status)"
grep -q "two different checkpoints for record" bundle/offhost/report-fork.txt || fail "not refused as a fork"
pass "two versions under one name: refused as a fork"

step "6. truncation as the database owner"
dc stop checkpoint-export checkpoint-upload kavach
kept_seq=$((10#$(newest_kept "$clean" | cut -c1-20)))
cut_to=$((kept_seq - 1))
[[ $cut_to -ge 1 ]] || fail "the chain is too short to truncate (newest kept checkpoint at $kept_seq)"
dc exec -T postgres psql -q -U kavach -d kavach -v ON_ERROR_STOP=1 -v cut="$cut_to" <<'SQL'
BEGIN;
-- The owner switches off the append-only triggers: a DB trigger does not
-- stop the database owner.
SET LOCAL session_replication_role = replica;
DELETE FROM agent_outcomes WHERE record_hash IN (
  SELECT hash FROM agent_decisions
  WHERE tenant_id = 'default' AND partition_id = 0 AND seq > :cut);
DELETE FROM agent_decisions WHERE tenant_id = 'default' AND partition_id = 0 AND seq > :cut;
DELETE FROM evidence_checkpoints
  WHERE tenant_id = 'default' AND partition_id = 0 AND chain = 'agent_decisions' AND seq > :cut;
UPDATE agent_evidence_chains SET head_seq = :cut, head_hash = (
  SELECT hash FROM agent_decisions WHERE tenant_id = 'default' AND partition_id = 0 AND seq = :cut)
  WHERE tenant_id = 'default' AND partition_id = 0;
COMMIT;
SQL
pass "the chain now ends at record $cut_to (the newest kept checkpoint is at $kept_seq)"
status=0
auditor "kavach-evidence export --out /offhost/bundle-cut --key-dir /auditor --key-id dev-export-1 >/dev/null &&
  kavach-evidence verify-bundle /offhost/bundle-cut --keys /auditor/trusted-keys.json --dev" \
  > bundle/offhost/report-cut-alone.txt 2>&1 || status=$?
cat bundle/offhost/report-cut-alone.txt
[[ $status -ne 1 ]] || fail "expected the truncated bundle to verify on its own (the gap kept copies close)"
pass "without kept copies the truncated bundle still verifies (exit $status)"
status=0
auditor "kavach-evidence verify-bundle /offhost/bundle-cut --keys /auditor/trusted-keys.json --dev \
  --kept-checkpoints /offhost/$clean" > bundle/offhost/report-cut.txt 2>&1 || status=$?
cat bundle/offhost/report-cut.txt
[[ $status -eq 1 ]] || fail "a truncated chain verified against the kept checkpoints (exit $status)"
grep -q "records after it were removed" bundle/offhost/report-cut.txt || fail "not refused as a truncation"
pass "against the kept checkpoints the truncation is refused: records were removed"

echo
echo "PASS off-host checkpoints: copied, write-only, create-only, locked, forks and truncation caught"
