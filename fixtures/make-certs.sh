#!/usr/bin/env bash
# Creates one P-256 and one P-384 test certificate for the fixtures.
# Test material only: never reuse these keys anywhere else.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs
for spec in "p256 P-256" "p384 P-384"; do
  set -- $spec
  openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$2" -nodes \
    -keyout "certs/$1.key" -out "certs/$1.crt" -days 365 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,DNS:other.name,IP:127.0.0.1" 2>/dev/null
done
# Containers run as other users; these are throwaway fixture keys.
chmod 644 certs/*.key certs/*.crt
openssl x509 -in certs/p256.crt -noout -subject -ext subjectAltName | head -1
echo "certificates written to $(pwd)/certs"
