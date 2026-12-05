#!/usr/bin/env bash
# Acceptance test 12: validate a qday CBOM against the official CycloneDX 1.6 schema.
# Uses Python jsonschema in a private virtualenv, so qday itself needs no extra crate.
#
# Usage: tests/validate-cbom.sh data/cbom.json
# Schemas and the virtualenv are cached in ${QDAY_CACHE:-$HOME/.cache/qday}.
set -euo pipefail
cbom="${1:?usage: $0 path/to/cbom.json}"
cache="${QDAY_CACHE:-$HOME/.cache/qday}"
schemas="$cache/cyclonedx-1.6.1"
venv="$cache/venv"
base="https://raw.githubusercontent.com/CycloneDX/specification/1.6.1/schema"

mkdir -p "$schemas"
for f in bom-1.6.schema.json spdx.schema.json jsf-0.82.schema.json; do
  [ -s "$schemas/$f" ] || curl -fsSL -o "$schemas/$f" "$base/$f"
done
if [ ! -x "$venv/bin/python" ]; then
  python3 -m venv "$venv"
  "$venv/bin/pip" install --quiet --disable-pip-version-check "jsonschema>=4.18" referencing
fi

"$venv/bin/python" -I - "$schemas" "$cbom" <<'PY'
import json, sys, pathlib
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

schemas, cbom = pathlib.Path(sys.argv[1]), sys.argv[2]
docs = {p.name: json.loads(p.read_text()) for p in schemas.glob("*.json")}
registry = Registry()
for name, doc in docs.items():
    res = Resource.from_contents(doc, default_specification=DRAFT7)
    registry = registry.with_resource(name, res)
    if "$id" in doc:
        registry = registry.with_resource(doc["$id"], res)
root = docs["bom-1.6.schema.json"]
validator = Draft7Validator(root, registry=registry)
doc = json.load(open(cbom))
errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
for e in errors[:20]:
    print(f"  /{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}")
if errors:
    print(f"FAIL: {len(errors)} schema error(s) in {cbom}")
    sys.exit(1)
print(f"OK: {cbom} is valid CycloneDX 1.6 ({len(doc.get('components', []))} components)")
PY
