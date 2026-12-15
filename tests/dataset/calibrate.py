"""Check qday's answer mapping on the dataset's calibration endpoints, CAL-01 to CAL-04.

The dataset asks tools to fix their mapping on these unscored endpoints before measuring
the scored ones. Expected answers come from the dataset's published per-profile
predictions, put through its published rules (rules.py):
- CAL-03, CAL-04: the "expected" field of manifests/v2/ordinary_endpoints.json.
- CAL-01, CAL-02: the construction table in docs/v2_design.md, copied below.

Usage: python3 -I calibrate.py DATASET_DIR SCAN_JSON
Exits 1 if any calibration answer differs.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from answers import QUESTIONS, answers  # noqa: E402
from rules import PROFILES, derive  # noqa: E402

# docs/v2_design.md, "Profiles and predictions": group code, R<code> = after a retry, F = fails.
DESIGN_TABLE = {
    "CAL-01": "29 4588 4588 R4588 F 29 F F F",
    "CAL-02": "29 4588 4588 29 F 29 F F 514",
}


def from_table(cells):
    obs = {}
    for p, c in zip(PROFILES, cells.split(), strict=True):
        obs[p] = {"ok": c != "F", "group": None if c == "F" else int(c.lstrip("R")), "retry": c.startswith("R")}
    return obs


def from_manifest(expected):
    return {p: {"ok": e["outcome"] == "ok", "group": e.get("group"), "retry": bool(e.get("hrr"))}
            for p, e in expected.items()}


R, scan = Path(sys.argv[1]), Path(sys.argv[2])
want = {ep: derive(from_table(cells)) for ep, cells in DESIGN_TABLE.items()}
for e in json.loads((R / "manifests/v2/ordinary_endpoints.json").read_text())["endpoints"]:
    if e["id"] in ("CAL-03", "CAL-04"):
        want[e["id"]] = derive(from_manifest(e["expected"]))

records = {r.get("tag"): r for r in json.loads(scan.read_text())}
diff = 0
for ep in sorted(want):
    r = records.get(ep)
    if r is None:
        print(f"  {ep}: not in the scan")
        diff += 1
        continue
    got = answers(r)
    # No answer is an abstention, which the dataset scores separately; only a different answer is a difference.
    bad = [q for q in QUESTIONS if got[q] is not None and got[q] != want[ep][q]]
    none = [q for q in QUESTIONS if got[q] is None]
    diff += len(bad)
    print(f"  {ep}: {len(QUESTIONS) - len(bad) - len(none)}/{len(QUESTIONS)} as predicted, {len(none)} no answer")
    for q in bad:
        print(f"      {q}: predicted {want[ep][q]}, qday {got[q]}")
    for q in none:
        print(f"      {q}: predicted {want[ep][q]}, qday gives no answer")
print(f"calibration: {diff} difference(s)")
sys.exit(1 if diff else 0)
