"""qday's answers to the dataset's v2 questions, from a qday scan alone.

This is the tool-to-answer mapping the dataset asks to fix on its calibration endpoints
before the scored ones are measured. It never reads the dataset's ground truth. Each scan
record names its endpoint by tag (#tag=KX-01 in the endpoint list). Where a record has no
evidence, there is no answer: the dataset counts that as an abstention.

Usage: python3 -I answers.py SCAN_JSON OUT_JSON [QDAY_VERSION]
Writes the dataset's self-check JSON (docs/selfcheck.md).
"""
import json
import sys
from pathlib import Path

HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PURE = {"MLKEM512", "MLKEM768", "MLKEM1024"}
CLASSICAL = {"X25519", "P-256", "P-384", "P-521"}
# The dataset's browser-like client P1: TLS 1.3 only, offering these groups.
P1_GROUPS = {"X25519MLKEM768", "X25519", "P-256"}
GROUP_Q = {"x25519mlkem768_supported": "X25519MLKEM768", "secp256r1mlkem768_supported": "SecP256r1MLKEM768",
           "secp384r1mlkem1024_supported": "SecP384r1MLKEM1024", "mlkem768_supported": "MLKEM768",
           "mlkem1024_supported": "MLKEM1024"}
QUESTIONS = (*GROUP_Q, "any_hybrid_supported", "any_pq_pure_supported", "tls12_handshake_succeeds",
             "tls13_handshake_succeeds", "browser_like_outcome", "classical_forced_by_hrr", "retry_behaviour")


def answers(r):
    """One record's answers; None where the scan has no evidence."""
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
    # The browser-like questions ask about P1, which offers TLS 1.3 only and X25519MLKEM768,
    # X25519 and P-256. qday's browser-like probe also offers TLS 1.2 and P-384, as browsers
    # do. Fixed on the calibration endpoints: CAL-04 (TLS 1.2 only) and CAL-02 (prefers P-384).
    # default_group falls back to another probe's group when the browser-like probe fails.
    err, dg = r.get("error") or "", r.get("default_group")
    if r["tls13"] is False:
        out = "fail"  # P1 offers TLS 1.3 only
    elif err.startswith("default probe failed") or (r["reachable"] and dg is None):
        out = "fail"
    elif dg in CLASSICAL:
        # A group P1 doesn't offer says nothing about what P1 would get.
        out = "classical" if dg in P1_GROUPS else None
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


def kind(r, q, answer):
    """explicit, or descriptive_only where a yes rests only on a HelloRetryRequest.

    qday can't complete SecP384r1MLKEM1024 or MLKEM512 handshakes: it reads support from
    the server's HelloRetryRequest, which the dataset counts as an offer response, not a
    completed handshake."""
    found = set(r.get("hybrid_groups") or [])
    if answer != "yes":
        return "explicit"
    if q == "secp384r1mlkem1024_supported":
        return "descriptive_only"
    if q == "any_hybrid_supported" and not found & (HYBRID - {"SecP384r1MLKEM1024"}):
        return "descriptive_only"
    return "explicit"


def rows(records):
    """Self-check rows for every record that has an endpoint tag."""
    out = []
    for r in sorted(records, key=lambda r: r.get("tag") or ""):
        if not r.get("tag"):
            continue
        got = answers(r)
        for q in QUESTIONS:
            if got[q] is not None:
                row = {"endpoint": r["tag"], "question": q, "answer": got[q]}
                if kind(r, q, got[q]) != "explicit":
                    row["kind"] = kind(r, q, got[q])
                out.append(row)
    return out


if __name__ == "__main__":
    scan, out = Path(sys.argv[1]), Path(sys.argv[2])
    version = sys.argv[3] if len(sys.argv) > 3 else "unknown"
    tool = {"name": "qday", "version": version,
            "invocation": "qday scan --endpoints endpoints.txt --out results.json; "
                          "answers mapped by qday tests/dataset/answers.py"}
    data = rows(json.loads(scan.read_text()))
    out.write_text(json.dumps({"tool": tool, "answers": data}, indent=1) + "\n")
    print(f"wrote {len(data)} answers for {len({r['endpoint'] for r in data})} endpoints to {out}")
