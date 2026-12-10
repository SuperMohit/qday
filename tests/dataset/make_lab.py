"""Build one nginx.conf from the dataset's endpoint configurations.

Copies only ssl_protocols, ssl_ecdh_curve and ssl_ciphers, and refuses any value with
characters outside a strict set. The dataset's files are read as text; none is mounted
or run. Writes lab.conf, ports.json and endpoints.txt (for qday scan) to OUT.

Usage: python3 -I make_lab.py DATASET_DIR OUT_DIR
"""
import json
import re
import sys
from pathlib import Path

R, out = Path(sys.argv[1]), Path(sys.argv[2])
FIRST_PORT = 9401

gt = json.loads((R / "measurements/v2/ground_truth.json").read_text())
rows = []
for name in ("endpoints", "endpoints_batch2"):
    rows += json.loads((R / "manifests" / f"{name}.json").read_text())["endpoints"]
rows += json.loads((R / "manifests/v2/ordinary_endpoints.json").read_text())["endpoints"]
config_of = {r["id"]: r["config"] for r in rows if r.get("openssl") == "3.5.7"}

SAFE = re.compile(r"[A-Za-z0-9:/_.\- ]+")
WANT = ("ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers")

servers, ports = [], {}
for i, (host, ep) in enumerate(sorted(gt["hosts"].items())):
    if not re.fullmatch(r"[a-z0-9-]+\.lab\.test", host):
        raise SystemExit(f"unexpected host name {host!r}")
    found = {}
    for line in (R / config_of[ep]).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        for d in WANT:
            m = re.fullmatch(rf"{d}\s+(.+?);", line)
            if m:
                if not SAFE.fullmatch(m.group(1)) or d in found:
                    raise SystemExit(f"{ep}: refusing {line!r}")
                found[d] = m.group(1)
    if "ssl_protocols" not in found or "ssl_ecdh_curve" not in found:
        raise SystemExit(f"{ep}: missing directives")
    port = FIRST_PORT + i
    ports[ep] = {"host": host, "port": port, **found}
    body = "".join(f"    {d} {v};\n" for d, v in found.items())
    servers.append(f"  server {{\n    listen {port} ssl;\n    server_name {host};\n{body}"
                   f"    location / {{ return 200 \"{ep}\\n\"; }}\n  }}\n")

# The dataset's lab uses a P-256 leaf. TLS 1.2 clients that offer only X25519 and P-256
# can't use a P-384 ECDSA certificate, so the fixture P-256 certificate is required.
conf = ("user www-data;\npid /run/nginx.pid;\nerror_log stderr warn;\nevents {}\nhttp {\n"
        "  access_log off;\n  ssl_session_cache off;\n  ssl_session_tickets off;\n"
        "  ssl_certificate /certs/p256.crt;\n  ssl_certificate_key /certs/p256.key;\n"
        + "".join(servers) + "}\n")
(out / "lab.conf").write_text(conf)
(out / "ports.json").write_text(json.dumps(ports, indent=1))
(out / "endpoints.txt").write_text("".join(f'{p["host"]}@127.0.0.1:{p["port"]}  #tag={ep}\n' for ep, p in ports.items()))
print(f"{len(ports)} endpoints on ports {FIRST_PORT}-{FIRST_PORT + len(ports) - 1}")
