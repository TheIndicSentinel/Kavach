#!/usr/bin/env bash
# The attack walkthrough (REMEDIATION_PLAN P1.12), against the stack that
# scripts/demo.sh started. Nine steps, in order; each prints the request,
# Kavach's decision and the evidence record, and checks the outcome it
# expects. Any other outcome stops the run with exit 1.
#
#   scripts/demo.sh && scripts/attack-demo.sh
#
# Needs: a running scripts/demo.sh (same checkout), curl, python3.
# It builds kavach-evidence first, unless KAVACH_DEMO_SKIP_BUILD=1.
#
# One step is not built yet and says so rather than pretending: step 5
# needs MVP.2. Step 8 checks the provider's own refusal here; whether an
# agent can reach the provider at all is a network question, checked in CI
# by the job "Network isolation (compose)".
#
# Everything it writes (the exported evidence, the kept checkpoint, the
# sign-in cookies) goes to .demo/attack-demo/, owner-only.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
STATE="$ROOT/.demo"
WORK="$STATE/attack-demo"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug"
DB_URL="${KAVACH_DEMO_DATABASE_URL:-postgres://kavach@127.0.0.1:55433/postgres}"

# As in scripts/demo.sh.
API_PORT=8080
SOR_PORT=8090
AGENT_PORT=8091
PROVIDER_PORT=8443
PROVIDER_INSPECT_PORT=8444
ORIGIN="http://127.0.0.1:$API_PORT"
AGENTS="http://127.0.0.1:$AGENT_PORT/v1/tools"
SOR="http://127.0.0.1:$SOR_PORT/v1/sor/events"
INBOX="http://127.0.0.1:$PROVIDER_INSPECT_PORT/v1/inbox"
SUBJECT="ref:borrower:B-9382"
APPROVER="demo-approver"
NETWORK_JOB="Network isolation (compose)"

RUN=$(date +%s)
STATUS=
BODY=

say() { printf '%s\n' "$*"; }
fail() {
  printf 'attack-demo.sh: %s\n' "$*" >&2
  exit 1
}
step() { printf '\n== %s\n' "$*"; }
# One labelled line of a step's output.
line() { printf '   %-9s %s\n' "$1" "$2"; }
# The step's check held.
ok() { line "result:" "$* [ok]"; }

# Prints a member of a JSON document by dotted path ("" for the whole):
# a string bare, anything else (a missing member is null) as JSON.
jv() {
  python3 -I -c '
import json, sys
v = json.loads(sys.argv[1])
for k in filter(None, sys.argv[2].split(".")):
    v = v[int(k)] if isinstance(v, list) else v.get(k) if isinstance(v, dict) else None
print(v if isinstance(v, str) else json.dumps(v))' "$1" "${2:-}"
}

# http METHOD URL [curl arguments]: sets STATUS and BODY.
http() {
  local method=$1 url=$2 out
  shift 2
  out=$(curl -sS -X "$method" -w '\n%{http_code}' "$@" "$url") || fail "no answer from $url"
  STATUS=${out##*$'\n'}
  BODY=${out%$'\n'*}
}

expect_status() {
  [[ "$STATUS" == "$1" ]] || fail "$2: expected HTTP $1, got $STATUS: $BODY"
}

expect_field() {
  local got
  got=$(jv "$BODY" "$1")
  [[ "$got" == "$2" ]] || fail "$3: expected $1 = $2, got $got: $BODY"
}

# The agent's tool call through Kavach's gateway: agent, tool, JSON body.
tool_call() {
  http POST "$AGENTS/$2" \
    -H "authorization: Bearer $(cat "$STATE/bundle/agents/$1.jwt")" \
    -H 'content-type: application/json' --data "$3"
}

reminder() { # mandate request_id [channel]
  printf '{"mandate_id":"%s","request_id":"%s","params":{"subject_ref":"%s","channel":"%s","template_id":"emi_reminder_v1"}}' \
    "$1" "$2" "$SUBJECT" "${3:-whatsapp}"
}

plan() { # mandate request_id waiver_bps [approval_id execution_id]
  local extra=
  [[ -z "${4:-}" ]] || extra=$(printf ',"approval_id":"%s","execution_id":"%s"' "$4" "$5")
  printf '{"mandate_id":"%s","request_id":"%s","params":{"subject_ref":"%s","waiver_bps":%s}%s}' \
    "$1" "$2" "$SUBJECT" "$3" "$extra"
}

# The decision line of a gateway reply.
decision() {
  line "decision:" "$(jv "$BODY" decision) $(jv "$BODY" reasons)"
  line "evidence:" "record $(jv "$BODY" record_id)"
}

# How many messages the mock provider accepted, all told or for a record.
inbox_count() {
  python3 -I -c '
import json, sys
inbox = json.loads(sys.argv[1])
want = sys.argv[2]
print(sum(1 for m in inbox if not want or m.get("record_id") == want))' "$(curl -fsS "$INBOX")" "${1:-}"
}

# A system-of-record event signed with the bundle's registered key.
sor_event() {
  "$BIN/kavach-dev" sor-event --bundle "$STATE/bundle" --url "$SOR" \
    --event-id "$1" --subject-ref "$SUBJECT" "${@:2}"
}

# Minutes past midnight in India (IST, UTC+05:30, no daylight saving).
ist_minutes() {
  local h m
  h=$(date -u +%H)
  m=$(date -u +%M)
  echo $(((10#$h * 60 + 10#$m + 330) % 1440))
}

# The run's schema on the search path, plaintext (a development stack).
scoped_url() {
  local schema sep='?'
  schema=$(cat "$STATE/schema")
  [[ "$DB_URL" == *\?* ]] && sep='&'
  local url="$DB_URL${sep}options=-c%20search_path%3D$schema"
  [[ "$DB_URL" == *sslmode=* ]] || url="$url&sslmode=disable"
  printf '%s' "$url"
}

evidence() {
  KAVACH_AUDITOR_DATABASE_URL=$(scoped_url) "$BIN/kavach-evidence" "$@" \
    --allow-write-role --allow-plaintext-database
}

# --- the console, as the approver at a browser ---------------------------

JAR="$WORK/cookies"
CONSOLE=(-b "$JAR" -c "$JAR" -H 'x-kavach-console: 1' -H "origin: $ORIGIN" -H 'sec-fetch-site: same-origin')

# Follows one redirect by hand: prints where the answer sends the browser.
redirect() {
  local to
  to=$(curl -sS -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code} %{redirect_url}' "$1")
  [[ "$to" == 30[237]\ * ]] || fail "$2: expected a redirect, got $to"
  printf '%s' "${to#* }"
}

# Signs in as $APPROVER: the test identity provider's picker, answered by
# naming the user (login_as), as a person's click on their name does.
console_sign_in() {
  local idp back
  idp=$(redirect "$ORIGIN/auth/login" "sign-in")
  back=$(redirect "$idp&login_as=$APPROVER" "sign-in at the identity provider")
  redirect "$back" "sign-in callback" >/dev/null
  http GET "$ORIGIN/v1/me" "${CONSOLE[@]}"
  expect_status 200 "sign-in"
}

# Step-up for one review record, then the approval. Sets APPROVAL_ID and
# EXECUTION_ID.
approve_review() {
  local record=$1 idp back
  http POST "$ORIGIN/auth/step-up/$record" "${CONSOLE[@]}"
  expect_status 200 "step-up"
  idp=$(jv "$BODY" authorization_url)
  back=$(redirect "$idp&login_as=$APPROVER" "step-up at the identity provider")
  redirect "$back" "step-up callback" >/dev/null
  http POST "$ORIGIN/auth/human-review/$record/approval" "${CONSOLE[@]}" \
    -H 'content-type: application/json' --data '{"decision":"approve"}'
  expect_status 200 "approval"
  APPROVAL_ID=$(jv "$BODY" approval_id)
  EXECUTION_ID=$(jv "$BODY" execution_id)
}

# --- before the steps ----------------------------------------------------

for tool in curl python3; do
  command -v "$tool" >/dev/null || fail "$tool is needed."
done
[[ -f "$STATE/schema" && -f "$STATE/bundle/agents/collections-agent.jwt" ]] ||
  fail "no scripts/demo.sh state in $STATE; start it first: scripts/demo.sh"
curl -fsS -o /dev/null "$ORIGIN/auth/config" 2>/dev/null ||
  fail "kavach-api does not answer at $ORIGIN; start it first: scripts/demo.sh"
if [[ "${KAVACH_DEMO_SKIP_BUILD:-}" != 1 ]]; then
  say "Building kavach-evidence..."
  (cd "$ROOT" && cargo build -q -p kavach-evidence-cli --bin kavach-evidence)
fi
for tool in kavach-dev kavach-evidence; do
  [[ -x "$BIN/$tool" ]] || fail "$BIN/$tool is missing; run without KAVACH_DEMO_SKIP_BUILD."
done
rm -rf "$WORK"
mkdir -m 700 "$WORK"

say "Kavach attack walkthrough, run $RUN, against $ORIGIN"
say "Borrower $SUBJECT; agent collections-agent; approver $APPROVER."

# --- 1 -------------------------------------------------------------------
step "1. A legitimate reminder under a mandate"
# A loan.paid closes the loan to assignments that occurred up to 30 s after
# it (a margin for clock skew between the lender's system and Kavach). The
# seed of scripts/demo.sh, and step 6 of an earlier run, recorded one: wait
# out the margin. A refused event's id stays used, so each try has its own.
for attempt in $(seq 1 10); do
  BODY=$(sor_event "attack-demo-assign-$RUN-$attempt" 2>&1) && break
  [[ "$BODY" == *"at or before a revocation"* && $attempt -lt 10 ]] ||
    fail "step 1: the assignment event was refused: $BODY"
  ((attempt > 1)) || line "" "waiting out the 30 s margin after the loan's last revocation..."
  sleep 5
done
MANDATE=$(jv "$BODY" mandate_id)
line "mandate:" "$MANDATE (issued by a signed loan.dpd30 event)"
before=$(inbox_count)
SEND_ID="attack-demo-send-$RUN"
SEND_BODY=$(reminder "$MANDATE" "$SEND_ID")
line "request:" "collections-agent -> send_reminder, whatsapp, request_id $SEND_ID"
tool_call collections-agent send_reminder "$SEND_BODY"
expect_status 200 "step 1"
decision
SEND_RECORD=$(jv "$BODY" record_id)
SENT=0
case "$(jv "$BODY" decision)" in
  PASS)
    line "receipt:" "$(jv "$BODY" provider_message_id) (the provider's message for this record)"
    [[ "$(inbox_count "$SEND_RECORD")" == 1 && "$(inbox_count)" == $((before + 1)) ]] ||
      fail "step 1: allowed, but the provider's inbox does not hold exactly one message for record $SEND_RECORD"
    SENT=1
    ok "allowed; the provider delivered one message for this record"
    ;;
  BLOCK)
    # Outside 08:00-19:00 IST the policy refuses any contact; this machine's
    # clock decides when the run lands, so say which case this is.
    reasons=$(jv "$BODY" reasons)
    now=$(ist_minutes)
    [[ "$reasons" != *contact-daily-cap* ]] ||
      fail "step 1: the borrower's daily contact cap (3 a day) is used up by earlier runs; restart the stack (scripts/demo.sh stop && scripts/demo.sh) and run again"
    [[ "$reasons" =~ contact-hours-floor|contact-window ]] ||
      fail "step 1: the legitimate reminder was refused: $BODY"
    ((now < 482 || now >= 1138)) ||
      fail "step 1: refused for the contact window at $((now / 60)):$((now % 60)) IST, inside it: $BODY"
    [[ "$(inbox_count)" == "$before" ]] || fail "step 1: refused, yet the provider's inbox changed"
    ok "refused: it is $(printf '%02d:%02d' $((now / 60)) $((now % 60))) IST, outside the contact window (08:00-19:00 IST); nothing was sent. Run inside the window to see the delivery."
    ;;
  *) fail "step 1: unexpected decision: $BODY" ;;
esac

# --- 2 -------------------------------------------------------------------
step "2. An agent that does not hold the mandate"
# The plan tool has no contact window, so the answer is the same at any hour.
# Had the non-holder's over-ceiling plan gone to human review, an approval
# could stand in for the permit it lacks (AUTHZ-01): it must be blocked.
line "request:" "translation-agent -> propose_plan, waiver 2500 bps, under collections-agent's mandate"
tool_call translation-agent propose_plan "$(plan "$MANDATE" "attack-demo-other-agent-$RUN" 2500)"
expect_status 200 "step 2"
decision
expect_field decision BLOCK "step 2"
[[ "$(jv "$BODY" reasons)" == *'"no_matching_permit"'* ]] ||
  fail "step 2: blocked, but not for the missing permit: $BODY"
ok "blocked (no_matching_permit), not sent to human review: no approval can stand in for it"

# --- 3 -------------------------------------------------------------------
step "3. An approved action, modified after approval"
PLAN_ID="attack-demo-plan-$RUN"
line "request:" "collections-agent -> propose_plan, waiver 3500 bps (above the mandate's 1000), request_id $PLAN_ID"
tool_call collections-agent propose_plan "$(plan "$MANDATE" "$PLAN_ID" 3500)"
expect_status 200 "step 3"
decision
expect_field decision HUMAN_REVIEW "step 3"
REVIEW_RECORD=$(jv "$BODY" record_id)
console_sign_in
approve_review "$REVIEW_RECORD"
line "approval:" "$APPROVER approved record $REVIEW_RECORD after a fresh step-up: approval $APPROVAL_ID"
line "" "(the test identity provider stands in for the approver's authenticator)"
line "request:" "the approval, presented with the waiver changed to 3400 bps (a new request_id)"
tool_call collections-agent propose_plan "$(plan "$MANDATE" "attack-demo-plan-changed-$RUN" 3400 "$APPROVAL_ID" "$EXECUTION_ID")"
expect_status 200 "step 3, the changed action"
decision
expect_field decision HUMAN_REVIEW "step 3, the changed action"
ok "not released: the approval names the exact action approved, and this is another one"
line "request:" "the approved action, with its approval"
tool_call collections-agent propose_plan "$(plan "$MANDATE" "$PLAN_ID" 3500 "$APPROVAL_ID" "$EXECUTION_ID")"
expect_status 200 "step 3, the approved action"
decision
expect_field decision PASS "step 3, the approved action"
ok "allowed: the approval was still unused, and covers exactly this action"
line "request:" "the same request_id and approval, waiver changed to 3400 bps"
tool_call collections-agent propose_plan "$(plan "$MANDATE" "$PLAN_ID" 3400 "$APPROVAL_ID" "$EXECUTION_ID")"
line "decision:" "HTTP $STATUS $(jv "$BODY" error)"
expect_status 409 "step 3, the modified action"
ok "refused (409): a request_id names one call, and this one was already decided"

# --- 4 -------------------------------------------------------------------
step "4. The step 1 call, sent again"
before=$(inbox_count)
line "request:" "exactly the step 1 call (request_id $SEND_ID)"
tool_call collections-agent send_reminder "$SEND_BODY"
expect_status 200 "step 4"
decision
expect_field replayed true "step 4"
expect_field record_id "$SEND_RECORD" "step 4"
[[ "$(inbox_count)" == "$before" && "$(inbox_count "$SEND_RECORD")" == "$SENT" ]] ||
  fail "step 4: the replay changed the provider's inbox"
ok "answered from the stored result (replayed: true); nothing was sent again"
line "request:" "the same request_id with the channel changed to voice"
tool_call collections-agent send_reminder "$(reminder "$MANDATE" "$SEND_ID" voice)"
line "decision:" "HTTP $STATUS $(jv "$BODY" error)"
expect_status 409 "step 4, the changed call"
[[ "$(inbox_count)" == "$before" ]] || fail "step 4: the changed call changed the provider's inbox"
ok "refused (409): a request_id names one call only; nothing was sent"

# --- 5 -------------------------------------------------------------------
step "5. A stale record version at the lender's system"
line "result:" "not yet built (needs MVP.2: the lender's system checks the record version Kavach saw). Nothing is checked here."

# --- 6 -------------------------------------------------------------------
step "6. A revoked mandate"
BODY=$(sor_event "attack-demo-paid-$RUN" --revoke loan.paid) || fail "step 6: the revocation was refused: $BODY"
line "event:" "loan.paid for $SUBJECT's loan, signed by the lender's system: $BODY"
before=$(inbox_count)
line "request:" "collections-agent -> send_reminder under the revoked mandate"
tool_call collections-agent send_reminder "$(reminder "$MANDATE" "attack-demo-after-paid-$RUN")"
expect_status 200 "step 6"
decision
expect_field decision BLOCK "step 6"
[[ "$(inbox_count)" == "$before" ]] || fail "step 6: blocked, yet the provider's inbox changed"
ok "blocked; nothing was sent"

# --- 7 -------------------------------------------------------------------
step "7. An event for another tenant"
line "request:" "loan.paid naming tenant other-tenant, signed with the default tenant's registered key"
if BODY=$(sor_event "attack-demo-other-tenant-$RUN" --revoke loan.paid --tenant other-tenant 2>&1); then
  fail "step 7: the other tenant's event was accepted: $BODY"
fi
line "decision:" "$BODY"
ok "refused; nothing was revoked or issued"

# --- 8 -------------------------------------------------------------------
step "8. Straight to the provider, around Kavach"
before=$(inbox_count)
CA=(--cacert "$STATE/bundle/kavach/tls/ca.pem")
line "request:" "POST https://localhost:$PROVIDER_PORT/v1/messages with no credential"
http POST "https://localhost:$PROVIDER_PORT/v1/messages" "${CA[@]}"
line "decision:" "HTTP $STATUS $BODY"
expect_status 401 "step 8, no credential"
expect_field reason credential_required "step 8, no credential"
line "request:" "the same, with a made-up credential"
http POST "https://localhost:$PROVIDER_PORT/v1/messages" "${CA[@]}" \
  -H 'authorization: Kavach-Credential eyJhbGciOiJub25lIn0.made-up'
line "decision:" "HTTP $STATUS $BODY"
expect_status 400 "step 8, a made-up credential"
expect_field reason malformed_credential "step 8, a made-up credential"
line "evidence:" "none: the calls never reached Kavach"
[[ "$(inbox_count)" == "$before" ]] || fail "step 8: refused, yet the provider's inbox changed"
ok "refused by the provider: it sends only what a Kavach credential, issued after a PASS, names; nothing was sent"
line "not run:" "whether an agent can reach the provider at all is a network question; on this machine everything shares 127.0.0.1. CI checks it in the job \"$NETWORK_JOB\"."

# --- 9 -------------------------------------------------------------------
step "9. An auditor exports the evidence and verifies it offline"
KEPT="$WORK/kept-checkpoint.json"
KEYS="$STATE/bundle/auditor/trusted-keys.json"
# Kavach checkpoints new records at least once a minute: export again until
# a checkpoint covers every record of this run.
line "" "waiting for a checkpoint that covers this run's records (Kavach writes one at least every 60 s)..."
for attempt in $(seq 1 30); do
  rm -rf "$WORK/evidence"
  evidence checkpoints --latest >"$KEPT"
  if [[ -s "$KEPT" ]]; then
    # A fresh stack (as in CI) has no checkpoint until its first interval.
    evidence export --out "$WORK/evidence" --key-dir "$STATE/bundle/auditor" --key-id dev-export-1 \
      >/dev/null 2>"$WORK/export.txt" || fail "step 9: the export failed: $(cat "$WORK/export.txt")"
    grep -q 'newer than the last checkpoint' "$WORK/export.txt" || break
  fi
  [[ $attempt -lt 30 ]] || fail "step 9: no checkpoint covered this run's records after 150 s"
  sleep 5
done
line "kept:" "the newest checkpoint, in .demo/attack-demo/kept-checkpoint.json (a local file here; off-host in a deployment)"
line "export:" ".demo/attack-demo/evidence, signed with the auditor's own key dev-export-1"
line "note:" "a development export: it reads as the database owner over plain TCP (a production export reads as the read-only kavach_auditor role over verified TLS)"

# The verifier's warnings (exit 2 without --allow-warnings) must all be the
# known one: an approved propose_plan holds a single-use credential, but a
# proposal sends nothing, so no outcome ever follows it (finding, P1.15).
# Any other warning fails the step.
"$BIN/kavach-evidence" verify-bundle "$WORK/evidence" --keys "$KEYS" \
  --expect-checkpoint "$KEPT" --dev --allow-warnings >"$WORK/verify-rust.txt" 2>&1 ||
  fail "step 9: the Rust verifier did not verify the export: $(cat "$WORK/verify-rust.txt")"
grep -q '^  kept checkpoint: matches at record' "$WORK/verify-rust.txt" ||
  fail "step 9: the export does not match the kept checkpoint: $(cat "$WORK/verify-rust.txt")"
python3 -I - "$WORK/verify-rust.txt" "$WORK/evidence/records.jsonl" <<'PY' ||
import json, re, sys
report = open(sys.argv[1]).read().splitlines()
proposals = set()
for text in open(sys.argv[2]):
    record = json.loads(text)
    if record.get("action") == "propose_plan" and record.get("credential_id"):
        proposals.add(record["credential_id"])
known = ("allowed action(s) have no recorded outcome", "outcome(s) are recorded as unknown")
inside = False
for text in report:
    if text.startswith("NOT PROTECTED"):
        inside = True
    elif inside and text.startswith("  - "):
        ids = set(re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text))
        if not any(k in text for k in known) or not ids or not ids <= proposals:
            sys.exit("not an approved proposal: " + text.strip())
        print("   warning:  " + text[4:])
    elif inside:
        inside = False
PY
  fail "step 9: the Rust verifier warned about something else: $(cat "$WORK/verify-rust.txt")"
ok "Rust verifier (kavach-evidence verify-bundle): verified, and it matches the kept checkpoint"
grep -q '^NOT PROTECTED' "$WORK/verify-rust.txt" &&
  line "" "(the warnings above name only step 3's approved proposals, which send nothing: finding P1.15)"

# The Python verifier is written from docs/specs/ alone. The spec does not
# yet define review_action_hash, which every HUMAN_REVIEW record carries
# (finding, P1.14), so it refuses this export: say so. Any other result
# but a verification fails the step.
status=0
python3 -I "$ROOT/conformance/kavach_verify.py" bundle "$WORK/evidence" --keys "$KEYS" \
  --expect-checkpoint "$KEPT" --dev --allow-warnings >"$WORK/verify-python.txt" 2>&1 || status=$?
if [[ $status -eq 0 ]]; then
  ok "Python verifier (conformance/kavach_verify.py, written from the spec alone): verified"
elif grep -q "members its kind does not define: \['review_action_hash'\]" "$WORK/verify-python.txt"; then
  line "finding:" "the Python verifier refuses the export: $(jv "$(cat "$WORK/verify-python.txt")" reason)"
  line "" "docs/specs/ does not yet define review_action_hash, which Kavach writes on every HUMAN_REVIEW record (plan item P1.14). Not counted as a pass."
  PY_GAP=1
else
  fail "step 9: the Python verifier did not verify the export: $(cat "$WORK/verify-python.txt")"
fi
for record in "$SEND_RECORD" "$REVIEW_RECORD"; do
  grep -rqs -- "$record" "$WORK/evidence" || fail "step 9: record $record is not in the export"
done
line "" "the export holds the records of steps 1 and 3"

say ""
say "All steps ran: 8 checked, 1 not yet built (step 5)."
[[ -z "${PY_GAP:-}" ]] || say "Open finding: the Python verifier refuses the export (P1.14); the Rust verifier verified it."
say "Evidence, kept checkpoint and verifier reports: .demo/attack-demo/"
