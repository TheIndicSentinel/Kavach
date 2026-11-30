#!/bin/bash
# checkpoint-upload: sends the checkpoints checkpoint-export left in the
# outbox to an S3-compatible bucket with object lock (P1.11, ADR-005 §13).
# Runs with the AWS CLI and a write-only credential (s3:PutObject on the
# prefix, nothing else); it never reads the database.
#
# Every write is create-only (`If-None-Match: *`): an object already under
# that name is never replaced. If one is there, the copy is logged and
# dropped, never retried under another name: the bucket keeps every version
# and the verifier's two-versions check is what catches a real conflict
# (scripts/fetch-kept-checkpoints.sh fetches every version). Retention comes
# from the bucket's default (compliance mode, set by whoever owns the bucket);
# this credential cannot set or change it.
#
# Only standard S3 calls: any S3 store with versioning, object lock and
# conditional writes works.
#
# Environment:
#   KAVACH_CHECKPOINT_BUCKET      the bucket (required)
#   KAVACH_CHECKPOINT_PREFIX      key prefix, e.g. kavach/ (optional; [A-Za-z0-9._/-])
#   KAVACH_CHECKPOINT_S3_ENDPOINT endpoint URL for a non-AWS store (optional)
#   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION (or the
#     AWS CLI's other credential sources): the write-only credential
#   KAVACH_CHECKPOINT_UPLOAD_INTERVAL_SECONDS  between runs (default 60; 5..3600)
#   KAVACH_CHECKPOINT_OUTBOX      the outbox folder (default /var/lib/kavach/outbox)
#   KAVACH_CHECKPOINT_METRICS_DIR if set, a Prometheus textfile is written here
#   KAVACH_CHECKPOINT_ONCE        if 1, run once and exit (tests)
set -euo pipefail

bucket=${KAVACH_CHECKPOINT_BUCKET:-}
prefix=${KAVACH_CHECKPOINT_PREFIX:-}
endpoint=${KAVACH_CHECKPOINT_S3_ENDPOINT:-}
interval=${KAVACH_CHECKPOINT_UPLOAD_INTERVAL_SECONDS:-60}
outbox=${KAVACH_CHECKPOINT_OUTBOX:-/var/lib/kavach/outbox}
metrics=${KAVACH_CHECKPOINT_METRICS_DIR:-}
once=${KAVACH_CHECKPOINT_ONCE:-0}

log() { printf '%s checkpoint-upload: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "FATAL: $*"; exit 78; }

[[ $bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || die "KAVACH_CHECKPOINT_BUCKET must be a valid bucket name"
if [[ -n $prefix ]]; then
  [[ $prefix =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/$ ]] && [[ ! $prefix =~ (^|/)\.\.?/ ]] \
    || die "KAVACH_CHECKPOINT_PREFIX must be [A-Za-z0-9._-] parts ending in /"
fi
[[ $interval =~ ^[0-9]{1,4}$ ]] && ((interval >= 5 && interval <= 3600)) \
  || die "KAVACH_CHECKPOINT_UPLOAD_INTERVAL_SECONDS must be 5..3600"
s3=(aws s3api)
[[ -z $endpoint ]] || s3+=(--endpoint-url "$endpoint")

write_metric() {
  [[ -n $metrics ]] || return 0
  local tmp="$metrics/.kavach_checkpoint_offhost.prom.$$"
  {
    echo "# HELP kavach_checkpoint_offhost_last_success_timestamp_seconds When checkpoint-upload last emptied its outbox: every checkpoint exported so far is in the bucket."
    echo "# TYPE kavach_checkpoint_offhost_last_success_timestamp_seconds gauge"
    echo "kavach_checkpoint_offhost_last_success_timestamp_seconds $(date +%s)"
  } > "$tmp" && mv -f "$tmp" "$metrics/kavach_checkpoint_offhost.prom" \
    || log "could not write the metric file in $metrics"
}

# One pass over the outbox, oldest first. Returns non-zero if anything is
# left for the next pass.
run_once() {
  local file rel key out sent=0 present=0
  shopt -s nullglob
  local files=("$outbox"/*/*/*.json)
  shopt -u nullglob
  for file in "${files[@]}"; do
    rel=${file#"$outbox"/}
    # Only names checkpoint-export writes: tenant/partition/<seq>-<hash>.json.
    if [[ ! $rel =~ ^[A-Za-z0-9._-]{1,128}/[0-9]{1,9}/[0-9]{20}-[0-9a-f]{64}\.json$ ]] \
      || [[ $rel =~ ^\.\.?/ ]]; then
      log "skipping an unexpected file in the outbox: $rel"
      continue
    fi
    key="$prefix$rel"
    if out=$("${s3[@]}" put-object --bucket "$bucket" --key "$key" --body "$file" \
      --content-type application/json --if-none-match '*' 2>&1 >/dev/null); then
      rm -f "$file"
      sent=$((sent + 1))
    elif [[ $out == *PreconditionFailed* || $out == *"(412)"* ]]; then
      # Already there: never replaced, never renamed (see the header).
      log "already in the bucket, not replaced: $key"
      rm -f "$file"
      present=$((present + 1))
    else
      log "upload failed, will retry: $key: ${out//$'\n'/ }"
      return 1
    fi
  done
  ((sent == 0)) || log "uploaded $sent checkpoint(s)"
  ((present == 0)) || log "$present checkpoint(s) were already in the bucket"
  write_metric
}

log "bucket $bucket, prefix '${prefix}', every ${interval}s, outbox $outbox"
while :; do
  status=0
  run_once || status=$?
  if [[ $once == 1 ]]; then exit "$status"; fi
  sleep "$interval"
done
