#!/bin/sh
# checkpoint-export: copies each new evidence checkpoint of one agent chain
# into an outbox folder, for checkpoint-upload to send off-host (P1.11,
# ADR-005 §13). Runs in the Kavach image as the read-only kavach_auditor
# role; it holds no key and no object-store credential.
#
# Each checkpoint becomes one file, named as its object key in the bucket:
#   <outbox>/<tenant>/<partition>/<seq, 20 digits>-<hash>.json
# holding the checkpoint as `kavach-evidence checkpoints` prints it.
#
# Environment:
#   KAVACH_AUDITOR_DATABASE_URL   the kavach_auditor role's URL (required)
#   KAVACH_DATABASE_CA            CA for Postgres's certificate (optional)
#   KAVACH_CHECKPOINT_TENANT      tenant (default: default)
#   KAVACH_CHECKPOINT_PARTITION   partition (default: 0)
#   KAVACH_CHECKPOINT_EXPORT_INTERVAL_SECONDS  between runs (default 60; 5..3600)
#   KAVACH_CHECKPOINT_OUTBOX      the outbox folder (default /var/lib/kavach/outbox)
#   KAVACH_CHECKPOINT_METRICS_DIR if set, a Prometheus textfile is written here
#   KAVACH_CHECKPOINT_ONCE        if 1, run once and exit (tests)
#
# Restart-safe: the newest seq copied is kept in <outbox>/.exported-seq.
# Without it everything is copied again; checkpoint-upload treats an object
# that already exists as done, so a repeat costs only time.
set -eu

: "${KAVACH_AUDITOR_DATABASE_URL:?set KAVACH_AUDITOR_DATABASE_URL (the kavach_auditor role)}"
tenant=${KAVACH_CHECKPOINT_TENANT:-default}
partition=${KAVACH_CHECKPOINT_PARTITION:-0}
interval=${KAVACH_CHECKPOINT_EXPORT_INTERVAL_SECONDS:-60}
outbox=${KAVACH_CHECKPOINT_OUTBOX:-/var/lib/kavach/outbox}
metrics=${KAVACH_CHECKPOINT_METRICS_DIR:-}
once=${KAVACH_CHECKPOINT_ONCE:-0}

log() { printf '%s checkpoint-export: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "FATAL: $*"; exit 78; }

# The tenant and partition become parts of an object key: a fixed charset,
# no empty or dot-only parts, no separators.
case "$tenant" in
  "" | . | .. | *[!A-Za-z0-9._-]*) die "KAVACH_CHECKPOINT_TENANT must be [A-Za-z0-9._-]+ and not . or .." ;;
esac
[ "${#tenant}" -le 128 ] || die "KAVACH_CHECKPOINT_TENANT is longer than 128 characters"
case "$partition" in
  "" | *[!0-9]*) die "KAVACH_CHECKPOINT_PARTITION must be a non-negative integer" ;;
esac
[ "${#partition}" -le 9 ] || die "KAVACH_CHECKPOINT_PARTITION is too large"
case "$interval" in
  "" | *[!0-9]*) die "KAVACH_CHECKPOINT_EXPORT_INTERVAL_SECONDS must be an integer" ;;
esac
[ "${#interval}" -le 4 ] && [ "$interval" -ge 5 ] && [ "$interval" -le 3600 ] \
  || die "KAVACH_CHECKPOINT_EXPORT_INTERVAL_SECONDS must be 5..3600"

dir="$outbox/$tenant/$partition"
state="$outbox/.exported-seq.$tenant.$partition"
mkdir -p "$dir" || die "cannot create $dir"
umask 027

write_metric() {
  [ -n "$metrics" ] || return 0
  tmp="$metrics/.kavach_checkpoint_export.prom.$$"
  {
    echo "# HELP kavach_checkpoint_export_last_success_timestamp_seconds When checkpoint-export last read the checkpoints and copied every new one to its outbox."
    echo "# TYPE kavach_checkpoint_export_last_success_timestamp_seconds gauge"
    echo "kavach_checkpoint_export_last_success_timestamp_seconds $(date +%s)"
  } > "$tmp" && mv -f "$tmp" "$metrics/kavach_checkpoint_export.prom" \
    || log "could not write the metric file in $metrics"
}

run_once() {
  after=0
  if [ -s "$state" ]; then
    after=$(cat "$state")
    case "$after" in "" | *[!0-9]*) log "ignoring a malformed $state"; after=0 ;; esac
  fi
  batch="$outbox/.batch.$$"
  errors="$outbox/.errors.$$"
  if ! kavach-evidence checkpoints --tenant "$tenant" --partition "$partition" \
    --after "$after" > "$batch" 2> "$errors"; then
    log "reading the checkpoints failed: $(tr '\n' ' ' < "$errors")"
    rm -f "$batch" "$errors"
    return 1
  fi
  rm -f "$errors"
  newest=$after
  copied=0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    # `"seq":` and `"hash":"` each occur once in a checkpoint line;
    # `head_hash` and `prev_checkpoint_hash` do not match `"hash":"`.
    seq=$(printf '%s\n' "$line" | sed -n 's/.*"seq":\([0-9][0-9]*\)[,}].*/\1/p')
    hash=$(printf '%s\n' "$line" | sed -n 's/.*"hash":"\([0-9a-f]\{64\}\)".*/\1/p')
    if [ -z "$seq" ] || [ -z "$hash" ] || [ "${#seq}" -gt 19 ]; then
      log "a checkpoint line without a readable seq and hash; stopping this run"
      rm -f "$batch"
      return 1
    fi
    name=$(printf '%020d-%s.json' "$seq" "$hash")
    if [ ! -e "$dir/$name" ]; then
      printf '%s\n' "$line" > "$dir/.$name.tmp" && mv -f "$dir/.$name.tmp" "$dir/$name" || {
        log "could not write $dir/$name"; rm -f "$batch"; return 1; }
      copied=$((copied + 1))
    fi
    if [ "$seq" -gt "$newest" ]; then newest=$seq; fi
  done < "$batch"
  rm -f "$batch"
  if [ "$newest" != "$after" ]; then
    printf '%s\n' "$newest" > "$state.tmp" && mv -f "$state.tmp" "$state"
  fi
  [ "$copied" -eq 0 ] || log "copied $copied checkpoint(s) to the outbox, newest record $newest"
  write_metric
  return 0
}

log "tenant $tenant, partition $partition, every ${interval}s, outbox $dir"
while :; do
  status=0
  run_once || status=$?
  if [ "$once" = 1 ]; then exit "$status"; fi
  sleep "$interval"
done
