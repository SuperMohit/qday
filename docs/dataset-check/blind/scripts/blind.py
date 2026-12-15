"""Blind test driver: new random endpoints on the dataset's own lab, measured with its own client.

Everything here calls the dataset repository's code (lab/reusable/lab.py, localhost_access.py)
or runs its image. The only new thing is the random endpoint configurations, which are written
to WORK/sealed and never printed.

  gen WORK N        draw N endpoint configs (sealed), write WORK/public/endpoints.txt
  up WORK           start blind + control endpoints, serve loopback ports (blocks)
  observe WORK GRP N  execution N: P0-P8 x 3 with the dataset's openssl client; GRP = control | blind
  down WORK         stop the lab
"""
import asyncio
import concurrent.futures
import hashlib
import json
import os
import secrets
import random
import subprocess
import sys
from pathlib import Path

REPO = Path(os.environ["DATASET_REPO"]).resolve()
sys.path.insert(0, str(REPO / "lab/reusable"))
import lab  # noqa: E402  (the dataset's own lab manager)
from localhost_access import serve  # noqa: E402

IMAGE = "ghcr.io/securagenai/pqc-tls-lab:2.0.0"
POOL = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768",
        "MLKEM1024", "X25519", "prime256v1", "secp384r1"]
PROTOCOLS = (["TLSv1.2 TLSv1.3", "TLSv1.3", "TLSv1.2"], [6, 3, 1])
# The dataset's own server template (lab/v2/configs/*/nginx.conf); only two lines vary.
TEMPLATE = """worker_processes 1;
error_log /dev/stderr info;
events {{ worker_connections 64; }}
http {{
    access_log /dev/stdout;
    ssl_session_cache off;
    ssl_session_tickets off;
    server {{
        listen 443 ssl;
        server_name {host};
        ssl_certificate     /certs/leaf.pem;
        ssl_certificate_key /certs/leaf.key;
        ssl_protocols {protocols};
        ssl_ecdh_curve {groups};
        location / {{ return 200 "{id}\\n"; }}
    }}
}}
"""


def control_rows():
    truth = json.loads((REPO / "measurements/v2/ground_truth.json").read_text())
    return [r for r in lab.endpoints() if r["id"] in truth["endpoints"]]


def all_rows(work):
    return json.loads((work / "public/rows.json").read_text()) + control_rows()


def gen(work, n):
    seed = secrets.token_hex(16)
    rng = random.Random(seed)
    (work / "sealed/configs").mkdir(parents=True)
    (work / "public").mkdir()
    rows = []
    for i in range(1, n + 1):
        ep, host = f"BL-{i:02d}", f"bl{i:02d}.lab.test"
        groups = rng.sample(POOL, rng.randint(1, 6))
        text = groups[0]
        for g in groups[1:]:  # sometimes split into server-preference tuples
            text += ("/" if rng.random() < 0.3 else ":") + g
        protocols = rng.choices(*PROTOCOLS)[0]
        path = work / f"sealed/configs/{host.split('.')[0]}/nginx.conf"
        path.parent.mkdir()
        path.write_text(TEMPLATE.format(host=host, id=ep, protocols=protocols, groups=text))
        rows.append(dict(id=ep, host=host, config=str(path)))
    (work / "sealed/seed.txt").write_text(seed + "\n")
    (work / "public/rows.json").write_text(json.dumps(rows, indent=1) + "\n")
    lines = "".join(f'{r["host"]}@127.0.0.1:{lab.FIRST_HOST_PORT + i}  #tag={r["id"]}\n'
                    for i, r in enumerate(rows))
    (work / "public/endpoints.txt").write_text(lines)
    digest = hashlib.sha256()
    for p in sorted((work / "sealed").rglob("*")):
        if p.is_file():
            digest.update(p.relative_to(work).as_posix().encode() + b"\0" + p.read_bytes())
    print(f"{n} sealed endpoints; sealed-set sha256 {digest.hexdigest()}")


def compose(model, *args, capture=False):
    cmd = ["docker", "compose", "--project-name", lab.PROJECT, "-f", "-", "--profile", "localhost", *args]
    out = subprocess.run(cmd, input=json.dumps(model), text=True, check=True,
                         stdout=subprocess.PIPE if capture else None)
    return out.stdout.strip() if capture else None


def model_for(work):
    rows, state = all_rows(work), lab.state_dir()
    model = lab.compose_model(rows, state, IMAGE)
    model["services"]["loopback"]["environment"]["LAB_HOSTS"] = " ".join(r["host"] for r in rows)
    return rows, state, model


def up(work):
    rows, state, model = model_for(work)
    lab.prepare_pki(state, [r["host"] for r in rows])
    compose(model, "up", "-d", "--no-build", "--wait")
    cid = compose(model, "ps", "-q", "loopback", capture=True)
    ports = range(lab.FIRST_HOST_PORT, lab.FIRST_HOST_PORT + len(rows))
    print(f"{len(rows)} endpoints up on 127.0.0.1:{ports.start}-{ports.stop - 1}", flush=True)
    asyncio.run(serve(rows, cid, ports))


def down(work):
    compose(model_for(work)[2], "down")


def profiles():
    out = {}
    for name in ("profiles.json", "profiles_batch2.json", "v2/profiles.json"):
        out.update(json.loads((REPO / "profiles" / name).read_text())["profiles"])
    return {p: out[p] for p in (f"P{i}" for i in range(9))}


def observe(work, group, execution):
    rows = control_rows() if group == "control" else json.loads((work / "public/rows.json").read_text())
    dest = work / ("control" if group == "control" else "sealed") / f"client-{execution}"
    dest.mkdir(parents=True)
    ca = lab.state_dir() / "pki/lab/certs/ca.pem"
    jobs = []
    for r in rows:
        for pid, prof in profiles().items():
            for rep in range(3):
                # tools/run_matrix.py client_cmd (openssl) on the dataset image, as lab/reusable/matrix.py runs it
                cmd = ["docker", "run", "--rm", "--pull", "never", "--network", lab.NETWORK,
                       "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--mount", f"type=bind,src={ca},dst=/certs/ca.pem,readonly", IMAGE,
                       "/opt/openssl/bin/openssl", "s_client", "-connect", f"{r['host']}:443",
                       "-servername", r["host"], "-CAfile", "/certs/ca.pem", "-verify_return_error", "-msg",
                       *prof["openssl"]]
                jobs.append((f"{r['id']}__{pid}__openssl__r{rep}", cmd))

    def run(job):
        hid, cmd = job
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        (dest / f"{hid}.txt").write_text(p.stdout + "\n--- stderr ---\n" + p.stderr)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(run, jobs))
    print(f"{group} execution {execution}: {len(jobs)} handshakes recorded for {len(rows)} endpoints")


if __name__ == "__main__":
    action, work = sys.argv[1], Path(sys.argv[2]).resolve()
    if action == "gen":
        gen(work, int(sys.argv[3]))
    elif action == "up":
        up(work)
    elif action == "observe":
        observe(work, sys.argv[3], sys.argv[4])
    elif action == "down":
        down(work)
