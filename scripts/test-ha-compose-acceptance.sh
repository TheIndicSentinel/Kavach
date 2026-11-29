#!/usr/bin/env bash
# Exercise the gated pilot Compose deployment and observe one API promotion.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
STATE=$(mktemp -d "${TMPDIR:-/tmp}/kavach-ha-compose.XXXXXX")
PROJECT="kavach-ha-acceptance-${RANDOM}-${$}"
OIDC_PID=
COMPOSE=(docker compose -p "$PROJECT" -f "$ROOT/deploy/docker-compose.pilot.yml" -f "$ROOT/deploy/docker-compose.ha-reference.yml" --profile ha-reference-gated)

cleanup() {
  local status=$?
  if [[ -n "$OIDC_PID" ]]; then kill "$OIDC_PID" 2>/dev/null || true; wait "$OIDC_PID" 2>/dev/null || true; fi
  "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$STATE"
  return "$status"
}
trap cleanup EXIT

for command in cargo docker openssl curl python3; do
  command -v "$command" >/dev/null || { printf 'Required command not found: %s\n' "$command" >&2; exit 1; }
done

test_config="$STATE/config"
test_tls="$STATE/db-tls"
test_api_tls="$STATE/api-tls"
# The image runs as a non-root user (uid 10001), which must read this bind
# mount. It holds only the public JWKS and example entities; the OIDC client
# secret stays in the private $STATE directory.
mkdir -m 755 "$test_config"
cp "$ROOT/crates/kavach-auth/policies/entities.example.json" "$test_config/entities.json"
# Generate an actual signing key/JWKS using the repository's OIDC test double.
# The process is stopped as soon as the JWKS file is written.
cd "$ROOT"
cargo build -q -p kavach-api --example oidc_double
"$ROOT/target/debug/examples/oidc_double" \
  --listen 127.0.0.1:0 \
  --client-secret-file "$STATE/oidc.secret" \
  --jwks-out "$test_config/jwks.json" \
  >"$STATE/oidc.log" 2>&1 &
OIDC_PID=$!
for _ in $(seq 1 100); do
  if [[ -s "$test_config/jwks.json" ]] && ! grep -q '"keys":\[\]' "$test_config/jwks.json"; then break; fi
  kill -0 "$OIDC_PID" 2>/dev/null || { cat "$STATE/oidc.log" >&2; exit 1; }
  sleep 0.1
done
[[ -s "$test_config/jwks.json" ]] || { cat "$STATE/oidc.log" >&2; exit 1; }
chmod 0644 "$test_config/entities.json" "$test_config/jwks.json"
kill "$OIDC_PID" 2>/dev/null || true
wait "$OIDC_PID" 2>/dev/null || true
OIDC_PID=

"$ROOT/scripts/pilot-db-tls.sh" "$test_tls"
# The APIs start hardened, so they serve TLS; clients verify with its CA.
"$ROOT/scripts/pilot-api-tls.sh" "$test_api_tls"
export KAVACH_PILOT_CONFIG_DIR="$test_config"
export KAVACH_PILOT_DB_TLS_DIR="$test_tls"
export KAVACH_PILOT_API_TLS_DIR="$test_api_tls"
export POSTGRES_PASSWORD="acceptance-owner-${RANDOM}-${$}"
export KAVACH_RUNTIME_DB_PASSWORD="acceptance-runtime-${RANDOM}-${$}"
export KAVACH_OIDC_ISSUER="https://issuer.example.test"
export KAVACH_OIDC_AUDIENCE="kavach-api"
export KAVACH_BIND_ADDRESS=127.0.0.1
read -r active_http active_grpc standby_http standby_grpc <<<"$(python3 - <<'PY'
import socket

ports = []
for _ in range(4):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        ports.append(str(sock.getsockname()[1]))
print(" ".join(ports))
PY
 )"
[[ -n "$active_http" && -n "$active_grpc" && -n "$standby_http" && -n "$standby_grpc" ]] || {
  echo 'could not select temporary listener ports' >&2
  exit 1
}
export KAVACH_HTTP_PORT="$active_http"
export KAVACH_GRPC_PORT="$active_grpc"
export KAVACH_HA_STANDBY_HTTP_PORT="$standby_http"
export KAVACH_HA_STANDBY_GRPC_PORT="$standby_grpc"

if ! "${COMPOSE[@]}" up --build --detach --wait --wait-timeout 300 kavach-api kavach-api-standby; then
  echo 'HA Compose stack did not become healthy' >&2
  "${COMPOSE[@]}" ps --all >&2 || true
  "${COMPOSE[@]}" logs --no-color kavach-api kavach-api-standby >&2 || true
  exit 1
fi
# First start: the key-init service announces the new key for verifiers.
"${COMPOSE[@]}" logs --no-color checkpoint-key-init | grep -q '"public_key"' || {
  echo 'checkpoint-key-init did not print the new public key' >&2
  "${COMPOSE[@]}" logs --no-color checkpoint-key-init >&2 || true
  exit 1
}

lease() {
  "${COMPOSE[@]}" exec -T postgres psql -U "${POSTGRES_USER:-kavach}" -d "${POSTGRES_DB:-kavach}" \
    -At -F '|' -c "SELECT holder_id, epoch FROM active_api_leases WHERE tenant_id = 'default'"
}

initial=""
for _ in $(seq 1 60); do
  initial=$(lease 2>/dev/null || true)
  [[ -n "$initial" ]] && break
  sleep 1
done
[[ -n "$initial" ]] || { echo 'HA lease was not established' >&2; "${COMPOSE[@]}" logs --no-color; exit 1; }
initial_holder=${initial%%|*}
initial_epoch=${initial#*|}
[[ "$initial_epoch" == 1 ]] || { printf 'expected initial lease epoch 1, got %s\n' "$initial" >&2; exit 1; }

# Both APIs start together, so either may win the first lease: stop the one
# that holds it. Stopping only that container models process loss; Postgres
# and the other API remain live. Promotion must change holder and advance the
# epoch.
acquired() { "${COMPOSE[@]}" logs --no-color "$1" | grep -c 'active API lease acquired' || true; }
if [[ "$(acquired kavach-api)" == 1 && "$(acquired kavach-api-standby)" == 0 ]]; then
  active=kavach-api survivor_port=$KAVACH_HA_STANDBY_HTTP_PORT
elif [[ "$(acquired kavach-api)" == 0 && "$(acquired kavach-api-standby)" == 1 ]]; then
  active=kavach-api-standby survivor_port=$KAVACH_HTTP_PORT
else
  echo 'expected exactly one API to hold the first lease' >&2
  "${COMPOSE[@]}" logs --no-color kavach-api kavach-api-standby >&2 || true
  exit 1
fi
"${COMPOSE[@]}" stop "$active" >/dev/null
promoted=""
for _ in $(seq 1 40); do
  promoted=$(lease 2>/dev/null || true)
  if [[ -n "$promoted" && "${promoted%%|*}" != "$initial_holder" && "${promoted#*|}" -gt "$initial_epoch" ]]; then break; fi
  sleep 1
done
[[ -n "$promoted" && "${promoted%%|*}" != "$initial_holder" && "${promoted#*|}" -gt "$initial_epoch" ]] || {
  printf 'standby did not promote; initial=%s current=%s\n' "$initial" "$promoted" >&2
  "${COMPOSE[@]}" logs --no-color
  exit 1
}

# The stopped active may refuse connection, while the promoted API must be
# live, over TLS that verifies against the pilot CA (no --insecure).
health() {
  curl --silent --output /dev/null --max-time 2 --cacert "$test_api_tls/ca.pem" \
    "https://localhost:${survivor_port}/health"
}
for _ in $(seq 1 20); do
  if health; then break; fi
  sleep 1
done
health
# Plain HTTP is not served.
if curl --silent --output /dev/null --max-time 2 "http://127.0.0.1:${survivor_port}/health"; then
  echo 'the promoted API answered plain HTTP; it must serve TLS only' >&2
  exit 1
fi
printf 'HA Compose acceptance passed: %s stopped, lease moved from %s to %s\n' "$active" "$initial" "$promoted"
