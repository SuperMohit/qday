"""Score a qday scan of the dataset lab against the dataset's ground truth.

Maps each scan record to the 12 v2 questions. Where the record has no evidence the answer
is an abstention, not a guess. Prints wrong answers, totals by question, and the total.

Usage: python3 -I score.py DATASET_DIR LAB_DIR SCAN_JSON
"""
import json
import sys
from pathlib import Path

R, lab, scan = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
truth = json.loads((R / "measurements/v2/ground_truth.json").read_text())["endpoints"]
ports = json.loads((lab / "ports.json").read_text())
by_port = {int(r["target"].rsplit(":", 1)[1]): r for r in json.loads(scan.read_text())}

HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PURE = {"MLKEM512", "MLKEM768", "MLKEM1024"}
CLASSICAL = {"X25519", "P-256", "P-384", "P-521"}
GROUP_Q = {"x25519mlkem768_supported": "X25519MLKEM768", "secp256r1mlkem768_supported": "SecP256r1MLKEM768",
           "secp384r1mlkem1024_supported": "SecP384r1MLKEM1024", "mlkem768_supported": "MLKEM768",
           "mlkem1024_supported": "MLKEM1024"}


def answers(r):
    a = {}
    found = set(r.get("hybrid_groups") or [])
    tls = r["reachable"] and r["kind"] == "tls"
    # qday tries every ML-KEM group (alone, or by HelloRetryRequest), so absence is a no.
    for q, g in GROUP_Q.items():
        a[q] = "yes" if g in found else ("no" if tls else None)
    a["any_hybrid_supported"] = "yes" if found & HYBRID else ("no" if tls else None)
    a["any_pq_pure_supported"] = "yes" if found & PURE else ("no" if tls else None)
    a["tls13_handshake_succeeds"] = {True: "yes", False: "no"}.get(r["tls13"])
    a["tls12_handshake_succeeds"] = {True: "yes", False: "no"}.get(r.get("tls12"))
    # default_group falls back to another probe's group when the browser-like probe fails.
    err, dg = r.get("error") or "", r.get("default_group")
    if err.startswith("default probe failed") or (r["reachable"] and dg is None):
        out = "fail"
    elif dg in CLASSICAL:
        out = "classical"
    elif dg in HYBRID | PURE:
        out = "hybrid"
    else:
        out = None
    a["browser_like_outcome"] = out
    retry = r.get("default_retry")
    if out == "fail":
        a["classical_forced_by_hrr"] = "not_applicable"
    elif out == "hybrid":
        a["classical_forced_by_hrr"] = "no"
    elif out == "classical" and retry is not None:
        a["classical_forced_by_hrr"] = "yes" if retry else "no"
    else:
        a["classical_forced_by_hrr"] = None
    r2h = r.get("retries_to_hybrid")
    if r2h is True:
        a["retry_behaviour"] = "retries_to_hybrid"
    elif r2h is False:
        a["retry_behaviour"] = "accepts_classical_share"
    elif tls and "X25519MLKEM768" not in found:
        a["retry_behaviour"] = "not_applicable"
    else:
        a["retry_behaviour"] = None
    return a


tot = {"right": 0, "wrong": 0, "abstain": 0}
per_q = {}
for ep, p in ports.items():
    got = answers(by_port[p["port"]])
    for q, want in truth[ep].items():
        k = "abstain" if got[q] is None else ("right" if got[q] == want else "wrong")
        tot[k] += 1
        per_q.setdefault(q, dict.fromkeys(tot, 0))[k] += 1
        if k == "wrong":
            print(f"  wrong  {ep} {q}: dataset {want}, qday {got[q]}")
for q, c in per_q.items():
    print(f"  {q:30} right {c['right']:2}  wrong {c['wrong']:2}  no answer {c['abstain']:2}")
print(f"qday: {tot['right']} right, {tot['wrong']} wrong, {tot['abstain']} no answer, of {sum(tot.values())}")
