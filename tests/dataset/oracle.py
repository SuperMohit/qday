"""Check the dataset's labels before trusting them.

Runs each of the dataset's client profiles (P0 to P8) with openssl s_client inside the lab
container, derives the v2 answers with the dataset's published rules
(docs/v2_design.md), and compares them with its ground truth. Exits 1 on any difference.

Usage: python3 -I oracle.py DATASET_DIR LAB_DIR [CONTAINER]
"""
import json
import re
import subprocess
import sys
from pathlib import Path

R, lab = Path(sys.argv[1]), Path(sys.argv[2])
container = sys.argv[3] if len(sys.argv) > 3 else "qday-dataset-lab"
ports = json.loads((lab / "ports.json").read_text())
truth = json.loads((R / "measurements/v2/ground_truth.json").read_text())["endpoints"]

# What each profile offers: the openssl flags from the dataset's profiles/*.json, kept here
# so that the check doesn't depend on the dataset's own files for its client side.
PROFILES = {
    "P0": ["-tls1_3", "-groups", "X25519:prime256v1"],
    "P1": ["-tls1_3", "-groups", "*X25519MLKEM768:*X25519:prime256v1"],
    "P2": ["-tls1_3", "-groups", "X25519MLKEM768"],
    "P3": ["-tls1_3", "-groups", "X25519MLKEM768:*X25519"],
    "P4": ["-tls1_3", "-groups", "MLKEM768"],
    "P5": ["-tls1_2", "-groups", "X25519:prime256v1"],
    "P6": ["-tls1_3", "-groups", "SecP256r1MLKEM768"],
    "P7": ["-tls1_3", "-groups", "SecP384r1MLKEM1024"],
    "P8": ["-tls1_3", "-groups", "MLKEM1024"],
}
CODES = {"X25519": 29, "prime256v1": 23, "secp256r1": 23, "secp384r1": 24,
         "X25519MLKEM768": 4588, "SecP256r1MLKEM768": 4587, "SecP384r1MLKEM1024": 4589,
         "MLKEM512": 512, "MLKEM768": 513, "MLKEM1024": 514}
MLKEM = (4587, 4588, 4589, 512, 513, 514)


def run(port, host, args):
    script = "echo | openssl s_client -connect 127.0.0.1:%d -servername %s -brief -msg %s 2>&1" % (
        port, host, " ".join(args))
    out = subprocess.run(["docker", "exec", container, "sh", "-c", script],
                         capture_output=True, text=True, timeout=30).stdout
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out) or re.search(r"Peer Temp Key: (?:ECDH, )?([\w-]+)", out)
    ok = "Protocol version:" in out and m is not None
    return {"ok": ok, "group": CODES.get(m.group(1), m.group(1)) if ok else None,
            "retry": len(re.findall(r">>> .*ClientHello", out)) > 1}


def derive(obs):
    yn = lambda p, g: "yes" if obs[p]["ok"] and obs[p]["group"] == g else "no"
    a = {
        "x25519mlkem768_supported": yn("P2", 4588),
        "mlkem768_supported": yn("P4", 513),
        "secp256r1mlkem768_supported": yn("P6", 4587),
        "secp384r1mlkem1024_supported": yn("P7", 4589),
        "mlkem1024_supported": yn("P8", 514),
        "tls12_handshake_succeeds": "yes" if obs["P5"]["ok"] else "no",
        "tls13_handshake_succeeds": "yes" if any(obs[p]["ok"] for p in PROFILES if p != "P5") else "no",
    }
    hybrid = ("x25519mlkem768_supported", "secp256r1mlkem768_supported", "secp384r1mlkem1024_supported")
    a["any_hybrid_supported"] = "yes" if any(a[q] == "yes" for q in hybrid) else "no"
    a["any_pq_pure_supported"] = "yes" if "yes" in (a["mlkem768_supported"], a["mlkem1024_supported"]) else "no"
    p1 = obs["P1"]
    if not p1["ok"]:
        a["browser_like_outcome"], a["classical_forced_by_hrr"] = "fail", "not_applicable"
    else:
        pq = p1["group"] in MLKEM
        a["browser_like_outcome"] = "hybrid" if pq else "classical"
        a["classical_forced_by_hrr"] = "yes" if (not pq and p1["retry"]) else "no"
    p3 = obs["P3"]
    if a["x25519mlkem768_supported"] == "no" or not p3["ok"]:
        a["retry_behaviour"] = "not_applicable"
    elif p3["retry"] and p3["group"] == 4588:
        a["retry_behaviour"] = "retries_to_hybrid"
    elif not p3["retry"] and p3["group"] in (29, 23):
        a["retry_behaviour"] = "accepts_classical_share"
    else:
        a["retry_behaviour"] = "unknown"
    return a


mismatches = cells = 0
for ep, p in ports.items():
    obs = {name: run(p["port"], p["host"], args) for name, args in PROFILES.items()}
    mine = derive(obs)
    for q, want in truth[ep].items():
        cells += 1
        if mine.get(q) != want:
            mismatches += 1
            print(f"  {ep} {q}: dataset says {want}, observed {mine.get(q)}")
print(f"labels: {cells - mismatches} of {cells} confirmed by observation")
sys.exit(1 if mismatches else 0)
