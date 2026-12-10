#!/usr/bin/env bash
# Acceptance test 2: scan every fixture and compare with expected.txt.
# Usage: fixtures/check.sh [path/to/qday]   (fixtures must be up: docker compose -f fixtures/compose.yml up -d --build)
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
qday="${1:-$here/../target/debug/qday}"
out="$here/../data/fixtures.json"

echo "== OpenSSL linked in each Debian image (need 3.5+ for hybrid)"
for svc in tls-classic tls-hybrid tls-groups pg16 pg18 smtp ssh; do
  v=$(docker compose -f "$here/compose.yml" exec -T "$svc" sh -c \
      'dpkg-query -W -f "\${Version}" libssl3t64 2>/dev/null || dpkg-query -W -f "\${Version}" libssl3 2>/dev/null' 2>/dev/null)
  printf "  %-12s %s\n" "$svc" "${v:-unknown}"
done

echo "== scan"
"$qday" scan --endpoints "$here/endpoints.txt" --out "$out" --jobs 1
echo "== compare with expected.txt"
fail=0
while read -r target want; do
  [ -z "$target" ] && continue
  got=$(python3 -c "import json,sys; r=[x for x in json.load(open('$out')) if x['target']==sys.argv[1]]; print(r[0]['status'] if r else 'missing')" "$target")
  if [ "$got" = "$want" ]; then mark=ok; else mark=FAIL; fail=1; fi
  printf "  %-4s %-40s want %-6s got %s\n" "$mark" "$target" "$want" "$got"
done < "$here/expected.txt"
exit $fail
