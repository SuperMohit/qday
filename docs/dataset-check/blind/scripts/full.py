"""Full-method collection with the dataset's own code: lab/reusable/matrix.collect for every
endpoint x profile x client (OpenSSL, Go) x 3 runs, each packet-captured and decoded by their
parser and by tshark, then tools/verify.main for the labels.

One change to their code, in this process only: run_matrix.validate_endpoint, an allowlist of
the 12 v1 endpoints, is switched off so the v2 and blind endpoints can be measured.

Each endpoint's expected outcome (verify's construction hypothesis) is the OpenSSL-only
observation from the earlier run, so verify flags any cell where the full method disagrees.

  collect WORK N   execution N for the 16 control and 24 blind endpoints
  label WORK N     verify.main -> WORK/full/labels-{control,blind}-N.jsonl
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

REPO = Path(os.environ["DATASET_REPO"]).resolve()
sys.path.insert(0, str(REPO / "lab/reusable"))
import matrix  # noqa: E402  (the dataset's reusable-lab measurement module)
sys.path.insert(0, str(Path(__file__).resolve().parent))
client_obs, verify = matrix.client_obs, matrix.verify

matrix.historical.validate_endpoint = lambda ep: None
PROFILES = {f"P{i}": None for i in range(9)}
for name in ("profiles.json", "profiles_batch2.json", "v2/profiles.json"):
    for k, v in json.loads((REPO / "profiles" / name).read_text())["profiles"].items():
        PROFILES[k] = v


def endpoints(work):
    import blind
    control = [dict(r, group="control") for r in blind.control_rows()]
    hidden = [dict(r, group="blind", openssl="3.5.7")
              for r in json.loads((work / "public/rows.json").read_text())]
    return control + hidden


def light_expected(work, row):
    """The OpenSSL-only observation for each profile (identical across its runs)."""
    src = work / ("control" if row["group"] == "control" else "sealed") / "client-1"
    out = {}
    for pid in PROFILES:
        n = verify.norm(client_obs.parse_openssl((src / f"{row['id']}__{pid}__openssl__r0.txt").read_text()))
        out[pid] = ({"outcome": "failed"} if n[0] == "failed" else
                    {"outcome": "ok", "version": n[1], "group": n[2], "hrr": n[3]})
    return out


def container_id(row):
    name = f"{matrix.PROJECT}-{row['host'].split('.')[0]}-1"
    return subprocess.check_output(["docker", "inspect", "--format", "{{.Id}}", name], text=True).strip()


def collect(work, execution):
    ca = matrix.state_dir() / "pki/lab/certs/ca.pem"
    lock = threading.Lock()
    rows = endpoints(work)
    outs = {}
    for group in ("control", "blind"):
        base = work / "full" / f"{group}-{execution}"
        out = base if group == "control" else work / "sealed" / "full" / f"blind-{execution}"
        out.mkdir(parents=True)
        (out / "pcap").mkdir()
        (out / "client").mkdir()
        outs[group] = (out, (out / "handshakes.jsonl").open("x"))

    def one_endpoint(row):
        out, sink = outs[row["group"]]
        cid = container_id(row)
        n = 0
        for pid, prof in PROFILES.items():
            for impl in (("openssl", "go") if prof.get("go") else ("openssl",)):
                for rep in range(3):
                    rec = matrix.collect(out, row, cid, pid, prof, impl, rep, ca)
                    with lock:
                        sink.write(json.dumps(rec) + "\n")
                        sink.flush()
                    n += 1
        return n

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        total = sum(pool.map(one_endpoint, rows))
    for _, sink in outs.values():
        sink.close()
    print(f"execution {execution}: {total} captured handshakes for {len(rows)} endpoints", flush=True)


def label(work, execution):
    rows = endpoints(work)
    profiles = work / "full/profiles.json"
    profiles.write_text(json.dumps({"profiles": PROFILES}, indent=2) + "\n")
    for group in ("control", "blind"):
        src = (work / "full" / f"control-{execution}" if group == "control"
               else work / "sealed/full" / f"blind-{execution}")
        manifest = src / "manifest.json"
        manifest.write_text(json.dumps({"endpoints": [
            {"id": r["id"], "expected": light_expected(work, r)} for r in rows if r["group"] == group]}))
        dest = src / "labels.jsonl"
        rc = verify.main([str(src / "handshakes.jsonl"), "--manifest", str(manifest),
                          "--profiles", str(profiles), "--out", str(dest)])
        bad = [json.loads(x) for x in dest.read_text().splitlines()]
        bad = [b for b in bad if not b["status"].startswith("confirmed")]
        if group == "control":
            for b in bad:
                print("  ", b["endpoint_id"], b["profile"], b["status"], b["detail"][:2])
        print(f"{group} execution {execution}: verify exit {rc}, {len(bad)} unconfirmed labels", flush=True)


if __name__ == "__main__":
    action, work = sys.argv[1], Path(sys.argv[2]).resolve()
    {"collect": collect, "label": label}[action](work, sys.argv[3])
