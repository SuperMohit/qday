#!/usr/bin/env bash
# Score qday against the PQC TLS Key-Exchange Regression Dataset v2.0.0.
# Results and method: docs/dataset-check.md.
#
# Runs none of the dataset's code. Its nginx group, protocol and cipher settings and its
# ground truth are read as text; the lab runs on the fixture nginx image, read-only,
# listening on 127.0.0.1:9401-9416 only. The labels are checked by observation before
# qday is scored.
#
# Usage: tests/dataset/run.sh [path/to/qday]
# Needs docker, curl, unzip and python3. Run fixtures/make-certs.sh first.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
qday="${1:-$root/target/debug/qday}"
container=qday-dataset-lab

# Zenodo records can't change once published; the digest pins this exact archive.
url="https://zenodo.org/records/24992265/files/pqc-tls-benchmark-dataset-v2.0.0.zip?download=1"
sha256=94f62cf2330e27b5c5589e65a9e40ac878e817b8259fb0b3b7d54095531d1eed

[ -s "$root/fixtures/certs/p256.crt" ] || { echo "run fixtures/make-certs.sh first" >&2; exit 1; }
[ -x "$qday" ] || { echo "no qday binary at $qday (cargo build)" >&2; exit 1; }

work="$(mktemp -d)"
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

echo "== download and verify the dataset"
curl -fsSL -o "$work/dataset.zip" "$url"
got=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$work/dataset.zip")
[ "$got" = "$sha256" ] || { echo "SHA-256 mismatch: $got" >&2; exit 1; }
mkdir "$work/src"
unzip -q "$work/dataset.zip" -d "$work/src"
dataset="$work/src/pqc-tls-benchmark-dataset-2.0.0"

echo "== build the lab"
python3 -I "$here/make_lab.py" "$dataset" "$work"
docker build -q -t qday-fixture-nginx "$root/fixtures/nginx" >/dev/null
docker run -d --rm --name "$container" -p 127.0.0.1:9401-9416:9401-9416 \
  --read-only --tmpfs /run --tmpfs /var/lib/nginx --tmpfs /var/log/nginx \
  -v "$root/fixtures/certs:/certs:ro" -v "$work/lab.conf:/etc/nginx/nginx.conf:ro" \
  qday-fixture-nginx >/dev/null
sleep 2

echo "== check the dataset's labels"
python3 -I "$here/oracle.py" "$dataset" "$work" "$container"

echo "== score qday"
"$qday" scan --endpoints "$work/endpoints.txt" --out "$work/qday.json" --jobs 4 >/dev/null 2>&1
python3 -I "$here/score.py" "$dataset" "$work" "$work/qday.json"
