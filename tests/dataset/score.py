"""Score a qday scan of the dataset lab against the dataset's ground truth.

Maps each scan record to the 12 v2 questions with answers.py. Where the record has no
evidence the answer is an abstention, not a guess. Prints wrong answers, totals by
question, and the total.

With ANSWERS_JSON, also writes qday's answers in the dataset's self-check format
(docs/selfcheck.md), for `make selfcheck TRUTH=v2 INPUT=ANSWERS_JSON`. QDAY_VERSION names
the build in its header.

Usage: python3 -I score.py DATASET_DIR LAB_DIR SCAN_JSON [ANSWERS_JSON]
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from answers import answers, kind  # noqa: E402

R, lab, scan = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
answers_out = Path(sys.argv[4]) if len(sys.argv) > 4 else None
truth = json.loads((R / "measurements/v2/ground_truth.json").read_text())["endpoints"]
ports = json.loads((lab / "ports.json").read_text())
by_port = {int(r["target"].rsplit(":", 1)[1]): r for r in json.loads(scan.read_text())}

tot = {"right": 0, "wrong": 0, "abstain": 0}
rows = []
per_q = {}
for ep, p in ports.items():
    rec = by_port[p["port"]]
    got = answers(rec)
    for q in truth[ep]:
        if got[q] is not None:
            row = {"endpoint": ep, "question": q, "answer": got[q]}
            if kind(rec, q, got[q]) != "explicit":
                row["kind"] = kind(rec, q, got[q])
            rows.append(row)
    for q, want in truth[ep].items():
        k = "abstain" if got[q] is None else ("right" if got[q] == want else "wrong")
        tot[k] += 1
        per_q.setdefault(q, dict.fromkeys(tot, 0))[k] += 1
        if k == "wrong":
            print(f"  wrong  {ep} {q}: dataset {want}, qday {got[q]}")
for q, c in per_q.items():
    print(f"  {q:30} right {c['right']:2}  wrong {c['wrong']:2}  no answer {c['abstain']:2}")
print(f"qday: {tot['right']} right, {tot['wrong']} wrong, {tot['abstain']} no answer, of {sum(tot.values())}")
if answers_out:
    version = os.environ.get("QDAY_VERSION", "unknown")
    tool = {"name": "qday", "version": version,
            "invocation": "qday scan --endpoints endpoints.txt --out results.json; "
                          "answers mapped by qday tests/dataset/answers.py"}
    answers_out.write_text(json.dumps({"tool": tool, "answers": rows}, indent=1) + "\n")
    print(f"wrote {len(rows)} answers to {answers_out}")
