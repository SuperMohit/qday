"""Runs inside the no-network sandbox with the dataset repo at /ds (read-only). Dataset code only.

  truth CLIENT_DIR1 CLIENT_DIR2 ROWS_JSON OUT_JSON   two executions' handshakes -> v2 answer key
      tools/client_obs.parse_openssl + tools/verify.norm per handshake; 3 identical runs
      required (verify.decide's nondeterminism rule); tools/v2_semantics.handshake_questions
      for the 12 answers; validated against the dataset's ground-truth schema.
  compare TRUTH_JSON                    control: must equal measurements/v2/ground_truth.json
  score ANSWERS_JSON TRUTH_JSON OUT_DIR tools/selfcheck_v2.report against TRUTH_JSON
"""
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, "/ds")
from tools import client_obs, verify  # noqa: E402
from tools.selfcheck_v2 import GROUND_SCHEMA, markdown, report  # noqa: E402
from tools.validate_semantics import validate  # noqa: E402
from tools.v2_semantics import handshake_questions  # noqa: E402


def labels(client_dir):
    runs = defaultdict(list)
    for f in sorted(Path(client_dir).glob("*.txt")):
        ep, pid, impl, rep = f.stem.split("__")
        obs = client_obs.parse_openssl(f.read_text())
        if obs["outcome"] == "harness_error":
            raise SystemExit(f"harness error: {f.name}")
        runs[ep, pid].append(verify.norm(obs))
    rows = []
    for (ep, pid), seen in sorted(runs.items()):
        if len(seen) != 3 or len(set(seen)) != 1:
            raise SystemExit(f"{ep} {pid}: runs disagree or missing ({len(seen)})")
        rows.append({"endpoint_id": ep, "profile": pid, "status": "confirmed_single_client",
                     "observed": list(seen[0])})
    return rows, sum(map(len, runs.values()))


def truth(dir1, dir2, rows_json, out):
    (first, n1), (second, n2) = labels(dir1), labels(dir2)
    blobs = ["".join(json.dumps(r) + "\n" for r in x).encode() for x in (first, second)]
    answers = handshake_questions(first, second)  # raises unless both executions agree
    hosts = {r["host"]: r["id"] for r in json.loads(Path(rows_json).read_text())}
    doc = {"hosts": hosts, "endpoints": {ep: answers[ep] for ep in hosts.values()},
           "label_sha256": [hashlib.sha256(b).hexdigest() for b in blobs]}
    validate(doc, GROUND_SCHEMA)
    Path(out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"answer key: {len(doc['endpoints'])} endpoints from {n1 + n2} handshakes in 2 agreeing executions")


def from_labels(labels1, labels2, rows_json, out):
    """Full method: tools/verify.main labels from two executions -> answer key (as replay_v2.derive)."""
    blobs = [Path(p).read_bytes() for p in (labels1, labels2)]
    first, second = ([json.loads(x) for x in b.splitlines()] for b in blobs)
    answers = handshake_questions(first, second)  # raises on any unconfirmed or disagreeing cell
    hosts = {r["host"]: r["id"] for r in json.loads(Path(rows_json).read_text())}
    doc = {"hosts": hosts, "endpoints": {ep: answers[ep] for ep in hosts.values()},
           "label_sha256": [hashlib.sha256(b).hexdigest() for b in blobs]}
    validate(doc, GROUND_SCHEMA)
    Path(out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"answer key: {len(doc['endpoints'])} endpoints from {len(first) + len(second)} confirmed labels")


def compare(truth_json):
    mine = json.loads(Path(truth_json).read_text())["endpoints"]
    theirs = json.loads(Path("/ds/measurements/v2/ground_truth.json").read_text())["endpoints"]
    diffs = [(ep, q, theirs[ep][q], mine.get(ep, {}).get(q)) for ep in theirs for q in theirs[ep]
             if mine.get(ep, {}).get(q) != theirs[ep][q]]
    for d in diffs:
        print("  %s %s: published %s, re-measured %s" % d)
    cells = sum(len(v) for v in theirs.values())
    print(f"control: {cells - len(diffs)} of {cells} published cells reproduced")
    sys.exit(1 if diffs else 0)


def score(answers, truth_json, out):
    result = report(Path(answers), "json", Path(truth_json))
    out = Path(out)
    (out / "report.json").write_text(json.dumps(result, indent=2) + "\n")
    (out / "summary.md").write_text(markdown(result))
    print(json.dumps(result["coverage"]), json.dumps(result["counts"]))


if __name__ == "__main__":
    {"truth": truth, "labels": from_labels, "compare": compare, "score": score}[sys.argv[1]](*sys.argv[2:])
