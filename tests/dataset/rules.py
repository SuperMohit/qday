"""The dataset's published rules (docs/v2_design.md, "Questions and semantic crosswalk"):
how the outcomes of client profiles P0 to P8 on one endpoint become its 12 v2 answers.

An observation per profile is {"ok": bool, "group": TLS group code or None, "retry": bool}.
"""

# What each profile offers: the openssl flags from the dataset's profiles/*.json.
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
MLKEM = (4587, 4588, 4589, 512, 513, 514)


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
