#!/usr/bin/env bash
# Creates the TLS certificate the pilot stack's kavach-api serves (HTTP and
# gRPC listeners), and the CA that clients verify it with.
#
#   scripts/pilot-api-tls.sh [out-dir] [extra-san ...]   # default: deploy/pilot-api-tls
#
#   e.g. scripts/pilot-api-tls.sh deploy/pilot-api-tls DNS:kavach.bank.internal
#
# Writes tls.crt and tls.key (for kavach-api only) and ca.pem (for clients:
# curl --cacert, the console's browser, SDKs). The certificate names
# localhost, 127.0.0.1 and the compose services kavach-api and
# kavach-api-standby; add the name clients use as extra SANs (DNS:... or
# IP:...). The CA's private key is deleted once the certificate is signed:
# to rotate, create a new directory and restart the stack.
#
# The key file is owner-only (0600). Compose copies it for the image's
# non-root user (the api-tls-init service); do not loosen its mode.
#
# A bank with its own PKI should issue the server certificate from it
# instead, and give clients that CA's certificate.
set -euo pipefail

out=${1:-deploy/pilot-api-tls}
shift || true
if [[ -e "$out/tls.key" || -e "$out/ca.pem" ]]; then
  echo "refusing to overwrite: $out already holds a certificate" >&2
  exit 1
fi
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

sans="DNS:localhost,IP:127.0.0.1,DNS:kavach-api,DNS:kavach-api-standby"
for san in "$@"; do
  [[ "$san" =~ ^(DNS|IP):[A-Za-z0-9.:*-]+$ ]] || {
    echo "extra SAN must look like DNS:name or IP:address, got: $san" >&2
    exit 1
  }
  sans="$sans,$san"
done

mkdir -p "$out"
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
  -subj "/CN=Kavach pilot API CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$out/ca.pem" 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=kavach-api" -keyout "$out/tls.key" -out "$work/tls.csr" 2>/dev/null

printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' \
  "$sans" > "$work/tls.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$out/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -CAserial "$work/ca.srl" -days 825 -extfile "$work/tls.ext" \
  -out "$out/tls.crt" 2>/dev/null

chmod 0644 "$out/ca.pem" "$out/tls.crt"
chmod 0600 "$out/tls.key"
openssl verify -CAfile "$out/ca.pem" "$out/tls.crt" >/dev/null
echo "wrote $out/tls.crt, $out/tls.key (kavach-api) and $out/ca.pem (clients); names: $sans; the CA key was not kept"
