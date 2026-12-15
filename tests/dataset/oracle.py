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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rules import PROFILES, derive  # noqa: E402

R, lab = Path(sys.argv[1]), Path(sys.argv[2])
container = sys.argv[3] if len(sys.argv) > 3 else "qday-dataset-lab"
ports = json.loads((lab / "ports.json").read_text())
truth = json.loads((R / "measurements/v2/ground_truth.json").read_text())["endpoints"]

# openssl s_client's group names, as TLS group codes.
CODES = {"X25519": 29, "prime256v1": 23, "secp256r1": 23, "secp384r1": 24,
         "X25519MLKEM768": 4588, "SecP256r1MLKEM768": 4587, "SecP384r1MLKEM1024": 4589,
         "MLKEM512": 512, "MLKEM768": 513, "MLKEM1024": 514}


def run(port, host, args):
    script = "echo | openssl s_client -connect 127.0.0.1:%d -servername %s -brief -msg %s 2>&1" % (
        port, host, " ".join(args))
    out = subprocess.run(["docker", "exec", container, "sh", "-c", script],
                         capture_output=True, text=True, timeout=30).stdout
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out) or re.search(r"Peer Temp Key: (?:ECDH, )?([\w-]+)", out)
    ok = "Protocol version:" in out and m is not None
    return {"ok": ok, "group": CODES.get(m.group(1), m.group(1)) if ok else None,
            "retry": len(re.findall(r">>> .*ClientHello", out)) > 1}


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
