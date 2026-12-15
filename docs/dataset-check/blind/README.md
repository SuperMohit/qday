# Blind test: qday on 24 new endpoints

December 2026. This tests qday's TLS scan on 24 endpoints that aren't in the [PQC TLS Key-Exchange Regression Dataset](https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset). They were built and labelled with the dataset's v2.0.0 lab image and tools. qday's answers were locked before the answer key was measured.

It follows the [self-check on the dataset's 16 published endpoints](../../dataset-check.md#self-check-with-the-datasets-own-lab-and-checker), where qday's answer mapping was written with the ground truth visible.

## Result

Scored with the dataset's `tools/selfcheck_v2.py`:

| Accuracy answers (9 questions, 24 endpoints) | Count |
|---|---:|
| Correct | 190 |
| Wrong | 2 |
| Abstained | 2 |
| `descriptive_only` | 22 |
| **Total** | **216** |

- **`descriptive_only`:** all 22 agree with the key. They rest on a HelloRetryRequest for SecP384r1MLKEM1024, a group qday can't complete a handshake with.
- **`retry_behaviour`:** 24 of 24 correct.
- **The two browser-like questions:** 46 of 48 agree with the key and 2 are abstentions. The checker marks the 46 `unlinked` and doesn't count them.

### What qday got wrong or left out

| Endpoint | Question | Key | qday | Cause |
|---|---|---|---|---|
| BL-04, BL-06 | `any_pq_pure_supported` | no | yes | **Mapping error.** Both servers support MLKEM512, and qday found it. The dataset's question covers only MLKEM768 and MLKEM1024, but `answers.py` counts MLKEM512 too. |
| BL-01 | `tls12_handshake_succeeds`, `tls13_handshake_succeeds` | no | no answer | **Gap in qday.** The server allows only TLS 1.2 but lists only ML-KEM groups, so no handshake completes. qday reported "legacy only" and recorded neither version. |
| BL-16 | `browser_like_outcome`, `classical_forced_by_hrr` | classical, no | no answer | **Intended.** The server chose P-384 for qday's client. The dataset's client doesn't offer P-384, so the mapping doesn't guess. |

Neither error has been fixed here: the answers are the ones that were locked.

## Method

1. **Frozen first.** The SHA-256 of qday's binary, the mapping (`tests/dataset/answers.py`) and the test scripts were logged before any endpoint existed. The scripts were amended once before the scan, to record two executions as the dataset's format requires, and again for the full method in step 4. `log.txt` has both changes.
2. **Random endpoints.** `scripts/blind.py` drew 1 to 6 groups from nine, their order and preference tuples, and the TLS versions. The configurations were hashed and not opened until qday had been scored.
3. **Answers locked.** qday scanned the 24 endpoints and its answers were hashed (10 December, 17:27 UTC).
4. **Key measured afterwards.** The first key came from the dataset's OpenSSL client alone. It was then rebuilt with the full method: `lab/reusable/matrix.py` with profiles P0 to P8, the OpenSSL and Go clients, three runs each, packet capture and tshark, in two executions, labelled by `tools/verify.py`.
5. **Control.** The dataset's 16 published endpoints went through the same steps in the same lab.

| Check on the answer key | Result |
|---|---|
| Captured handshakes, 40 endpoints, two executions | 3,600 |
| Labels confirmed by `verify.py` | 720 of 720 |
| Published ground truth reproduced on the 16 control endpoints | 192 of 192 |
| Blind key from the full method against the OpenSSL-only key | 288 of 288 identical |

## Limits

- **Self-run.** The endpoints, the scripts and the log are the qday author's own, and no third party held the key. The log's times come from the author's machine.
- **The full-method key came later.** It was measured on 15 December, after the OpenSSL-only key and the configurations had been seen. qday's answers were already locked and are unchanged.
- **Two departures from the dataset's procedure:**
  - `run_matrix.py` accepts only the 12 version 1 endpoints, so that check was switched off.
  - `verify.py` needs an expected outcome for each profile. Random endpoints have no prediction, so the OpenSSL-only observations were used.
- **One client for three profiles.** As in the dataset, P3, P4 and P8 are measured with OpenSSL only.
- **An interruption.** A full disk and a reboot stopped the work between 11 and 15 December. The hashes of the configurations and answers were checked again before it resumed, and one lost log entry was restored and marked.
- **One server stack.** Every endpoint is nginx 1.30.4 with OpenSSL 3.5.7.

## Check it yourself

Score the answers again, from the root of the dataset's v2.0.0 repository, with `BLIND` set to this folder:

```sh
python3 -c 'import sys, pathlib as p; from tools.selfcheck_v2 import report
b = p.Path(sys.argv[1]); print(report(b / "qday-answers.json", "json", b / "answer-key.json")["counts"]["strict"])' "$BLIND"
```

Check, from this folder, that the configurations are the ones hashed in `log.txt` before the scan:

```sh
python3 -c 'import hashlib, pathlib as p
h = hashlib.sha256()
for f in sorted(p.Path("sealed").rglob("*")):
    if f.is_file(): h.update(f.as_posix().encode() + b"\0" + f.read_bytes())
print(h.hexdigest())'
```

Expected: `d00112a91e3fe44609d447cd73171c21ec991e3b2d0abcfc4bfbf575f3f2866a`

## Files

| File | What it is |
|---|---|
| `qday-answers.json` | qday's locked answers, in the self-check format |
| `qday-scan.json` | The qday scan they were made from |
| `answer-key.json` | The answer key from the full method, in the dataset's ground-truth format |
| `score.json` | The checker's full report. Its header names the dataset's ground truth, but the key used is `answer-key.json`. |
| `labels/` | `verify.py` labels for the blind and control endpoints, both executions |
| `sealed/` | The 24 nginx configurations and the random seed |
| `endpoints.txt` | The target list qday scanned |
| `log.txt` | The log, with hashes |
| `scripts/` | The scripts that drew the endpoints and called the dataset's code |

The packet captures aren't included; they're available on request.

## Endpoints

"Agrees" counts answers that match the key, including the ones the checker doesn't count.

| Endpoint | Server groups | TLS | Browser-like client gets | Agrees |
|---|---|---|---|---:|
| BL-01 | `MLKEM1024:X25519MLKEM768` | 1.2 | fail | 10/12 |
| BL-02 | `prime256v1/MLKEM1024:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM512:secp384r1` | 1.2, 1.3 | classical | 12/12 |
| BL-03 | `X25519MLKEM768/secp384r1:SecP384r1MLKEM1024/MLKEM1024:prime256v1` | 1.3 | hybrid | 12/12 |
| BL-04 | `secp384r1:SecP384r1MLKEM1024:prime256v1:MLKEM512` | 1.3 | classical | 11/12 |
| BL-05 | `MLKEM1024:X25519MLKEM768:MLKEM512:MLKEM768:prime256v1/secp384r1` | 1.2, 1.3 | hybrid | 12/12 |
| BL-06 | `X25519MLKEM768:prime256v1:MLKEM512` | 1.2, 1.3 | hybrid | 11/12 |
| BL-07 | `prime256v1/SecP256r1MLKEM768` | 1.2, 1.3 | classical | 12/12 |
| BL-08 | `MLKEM1024:X25519:SecP384r1MLKEM1024` | 1.2, 1.3 | classical | 12/12 |
| BL-09 | `MLKEM512:X25519:MLKEM768` | 1.3 | classical | 12/12 |
| BL-10 | `MLKEM512/SecP256r1MLKEM768:SecP384r1MLKEM1024/MLKEM1024` | 1.2, 1.3 | fail | 12/12 |
| BL-11 | `SecP384r1MLKEM1024:MLKEM1024:prime256v1/X25519MLKEM768:MLKEM768:secp384r1` | 1.3 | classical | 12/12 |
| BL-12 | `X25519` | 1.3 | classical | 12/12 |
| BL-13 | `X25519:prime256v1:MLKEM768/secp384r1:X25519MLKEM768` | 1.3 | classical | 12/12 |
| BL-14 | `MLKEM1024:secp384r1:prime256v1:MLKEM512:MLKEM768:SecP384r1MLKEM1024` | 1.2, 1.3 | classical | 12/12 |
| BL-15 | `MLKEM512:X25519:MLKEM768:MLKEM1024:prime256v1/secp384r1` | 1.2, 1.3 | classical | 12/12 |
| BL-16 | `secp384r1/SecP384r1MLKEM1024:MLKEM1024:MLKEM768/SecP256r1MLKEM768:X25519` | 1.3 | classical | 10/12 |
| BL-17 | `X25519:MLKEM512:MLKEM1024:prime256v1/SecP384r1MLKEM1024` | 1.2, 1.3 | classical | 12/12 |
| BL-18 | `X25519:SecP384r1MLKEM1024` | 1.3 | classical | 12/12 |
| BL-19 | `secp384r1:SecP256r1MLKEM768:MLKEM768:SecP384r1MLKEM1024:prime256v1/MLKEM1024` | 1.3 | classical | 12/12 |
| BL-20 | `SecP384r1MLKEM1024` | 1.2, 1.3 | fail | 12/12 |
| BL-21 | `SecP384r1MLKEM1024:MLKEM768:prime256v1/X25519:secp384r1` | 1.3 | classical | 12/12 |
| BL-22 | `SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:SecP256r1MLKEM768:prime256v1:X25519` | 1.2, 1.3 | hybrid | 12/12 |
| BL-23 | `SecP256r1MLKEM768:prime256v1:X25519MLKEM768/X25519:SecP384r1MLKEM1024:MLKEM1024` | 1.2, 1.3 | hybrid | 12/12 |
| BL-24 | `X25519:SecP256r1MLKEM768:X25519MLKEM768:MLKEM768:MLKEM512` | 1.3 | hybrid | 12/12 |

## Attribution

The dataset is by Georgios Feretzakis and Alexandros Papaspyridis ([Zenodo 10.5281/zenodo.24992265](https://doi.org/10.5281/zenodo.24992265)), with data under CC BY 4.0 and code under Apache-2.0. The nginx configurations are adapted from its lab templates. This test isn't part of the dataset or its scored results.
