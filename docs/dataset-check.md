# qday against the PQC TLS Key-Exchange Regression Dataset

December 2026. This report scores qday's TLS scan against an independent ground truth.

## The dataset

[PQC TLS Key-Exchange Regression Dataset](https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset) v2.0.0, by Georgios Feretzakis and Alexandros Papaspyridis ([arXiv:2612.05462](https://arxiv.org/abs/2612.05462), [Zenodo 10.5281/zenodo.24992265](https://doi.org/10.5281/zenodo.24992265)). Data under CC BY 4.0, code under Apache-2.0.

It defines 16 nginx endpoints on OpenSSL 3.5 and asks 12 questions of each, 192 answers in all:

- Support for each ML-KEM group: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, and whether any hybrid or any pure ML-KEM group is supported.
- Whether a TLS 1.2 and a TLS 1.3 handshake succeed.
- What a browser-like client gets (hybrid, classical or fail), and whether the server forced it to classical with a HelloRetryRequest.
- Retry behaviour: whether the server asks a client that sends only an X25519 key share for the hybrid share, or accepts the X25519 share.

## Method

1. **Integrity.** The source archive from Hugging Face matches the Zenodo record (MD5) and the GitHub `v2.0.0` tag (file by file). None of the dataset's scripts were run.
2. **Lab.** Each endpoint's `ssl_protocols`, `ssl_ecdh_curve` and `ssl_ciphers` settings were copied, after validation, into one nginx configuration on the fixture image (Debian 13 nginx, OpenSSL 3.5.10) with the fixture P-256 certificate. The dataset's lab uses OpenSSL 3.5.7 and a P-256 certificate.
3. **Labels checked first.** Every label was derived again with `openssl s_client`, using the dataset's nine client profiles (P0 to P8) and its published rules. All 192 matched.
4. **Scoring.** `qday scan` ran against the 16 endpoints. Each record was mapped to the 12 answers. Where the scan has no evidence the answer counts as an abstention, not a guess.

To reproduce: `fixtures/make-certs.sh`, `cargo build`, then `tests/dataset/run.sh`. The script downloads the archive from Zenodo, checks its SHA-256, builds the lab, stops if any label fails the check in step 3, and prints the score. It needs Docker, curl, unzip and Python 3.

## Results

| qday version | Right | Wrong | No answer |
|---|---:|---:|---:|
| Before ML-KEM selection checks (commit `dadc967`) | 79 | 5 | 108 |
| This version | **190** | **2** | **0** |

Before this version, qday:

- missed SecP384r1MLKEM1024, so KX-14 and KX-16 scanned as not hybrid (4 wrong answers);
- tested only the first ML-KEM group it found, and recorded neither TLS 1.2 nor retries (108 abstentions).

The two remaining misses are on PV-01, which speaks only TLS 1.2. The dataset's browser-like client offers only TLS 1.3, so it records a failure, and the retry question becomes not applicable. qday's browser-like client also offers TLS 1.2, as browsers do, so it records the classical group the server picks. qday keeps this behaviour on purpose. The mapping in `tests/dataset/answers.py` has since been changed to allow for it, so `run.sh` now prints 192 right; see [Self-check](#self-check-with-the-datasets-own-lab-and-checker).

### By question

| Question | Right | Wrong |
|---|---:|---:|
| x25519mlkem768_supported | 16 | 0 |
| secp256r1mlkem768_supported | 16 | 0 |
| secp384r1mlkem1024_supported | 16 | 0 |
| mlkem768_supported | 16 | 0 |
| mlkem1024_supported | 16 | 0 |
| any_hybrid_supported | 16 | 0 |
| any_pq_pure_supported | 16 | 0 |
| tls12_handshake_succeeds | 16 | 0 |
| tls13_handshake_succeeds | 16 | 0 |
| browser_like_outcome | 15 | 1 |
| classical_forced_by_hrr | 15 | 1 |
| retry_behaviour | 16 | 0 |

### By endpoint

No endpoint is green. The lab certificate is P-256, which qday grades as a weak key.

| Endpoint | Server groups | TLS | qday status | ML-KEM groups found | Browser-like client gets | Right |
|---|---|---|---|---|---|---:|
| KX-01 | `X25519:prime256v1` | 1.2, 1.3 | red | none | X25519 | 12/12 |
| KX-02 | `X25519MLKEM768:X25519:prime256v1` | 1.2, 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |
| KX-02-t13 | `X25519MLKEM768:X25519:prime256v1` | 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |
| KX-03 | `X25519/X25519MLKEM768:prime256v1` | 1.2, 1.3 | red | X25519MLKEM768 | X25519 | 12/12 |
| KX-03a | `X25519:X25519MLKEM768:prime256v1` | 1.2, 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |
| KX-04 | `X25519MLKEM768` | 1.2, 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |
| KX-05 | `MLKEM768:X25519:prime256v1` | 1.2, 1.3 | red | MLKEM768 | X25519 | 12/12 |
| KX-13 | `SecP256r1MLKEM768:X25519:prime256v1` | 1.2, 1.3 | red | SecP256r1MLKEM768 | X25519 | 12/12 |
| KX-14 | `SecP384r1MLKEM1024:X25519:prime256v1` | 1.2, 1.3 | red | SecP384r1MLKEM1024 | X25519 | 12/12 |
| KX-15 | `MLKEM1024:X25519:prime256v1` | 1.2, 1.3 | red | MLKEM1024 | X25519 | 12/12 |
| KX-16 | `SecP384r1MLKEM1024` | 1.2, 1.3 | amber | SecP384r1MLKEM1024 | fails | 12/12 |
| KX-17 | `MLKEM1024` | 1.3 | amber | MLKEM1024 | fails | 12/12 |
| PV-01 | `X25519:prime256v1` | 1.2 | red | none | X25519 | 10/12 |
| RT-01 | `X25519MLKEM768/X25519:prime256v1` | 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |
| RT-02 | `prime256v1/X25519MLKEM768:X25519` | 1.3 | red | X25519MLKEM768 | P-256, after a HelloRetryRequest | 12/12 |
| RT-03-fixed | `DEFAULT` | 1.3 | amber | X25519MLKEM768 | X25519MLKEM768 | 12/12 |

The red endpoints with ML-KEM (KX-03, KX-05, KX-13, KX-14, KX-15, RT-02) support a post-quantum group, but a browser-like client still gets a classical one. Before this version, qday graded KX-03, KX-05, KX-13, KX-15 and RT-02 amber. It graded KX-14 and KX-16 red as not hybrid; KX-16 is now amber, since its only group is ML-KEM but qday can't read its certificate.

## Self-check with the dataset's own lab and checker

On 10 December 2026 qday was also run the way the dataset documents: its published lab image (`ghcr.io/securagenai/pqc-tls-lab:2.0.0`, OpenSSL 3.5.7), its calibration endpoints first, then `make selfcheck TRUTH=v2`.

| Accuracy answers (9 questions, 16 endpoints) | Count |
|---|---:|
| Correct | 140 |
| Wrong | 0 |
| Abstained | 0 |
| `descriptive_only` | 4 |

The four `descriptive_only` answers agree with the ground truth, but rest on a HelloRetryRequest rather than a completed handshake (SecP384r1MLKEM1024, on KX-14 and KX-16). All 16 `retry_behaviour` answers are correct. The 32 answers to the two browser-like questions also agree, but the checker marks them `unlinked`, because no captured handshake supports them, and doesn't count them.

- **Answers file:** [`dataset-check/qday-answers-v2.json`](dataset-check/qday-answers-v2.json), SHA-256 `640181a434b07b5b1f4718c272a50fd9458e52f819adab46f26fcb4f7c3bc6c3`. To check it, run `make selfcheck TRUTH=v2 INPUT=<path to the file>` in the dataset repository.
- **Mapping:** `tests/dataset/answers.py` turns a qday scan into those answers, and `tests/dataset/calibrate.py` checks it on CAL-01 to CAL-04. Calibration changed the mapping, not qday: the dataset's browser-like client offers only TLS 1.3 with X25519MLKEM768, X25519 and P-256, while qday's also offers TLS 1.2 and P-384. A server without TLS 1.3 now maps to `fail`, and a group the dataset's client doesn't offer maps to no answer.
- **Not a blind result:** the mapping was fixed before the scored run, but it was written with the ground truth visible. A [blind test on 24 new endpoints](dataset-check/blind/README.md) followed.
- **Known error in the mapping:** it counts MLKEM512 towards `any_pq_pure_supported`, which the dataset defines as MLKEM768 or MLKEM1024. None of the 16 endpoints uses MLKEM512, so these results aren't affected.

## Limits

- The lab ran on OpenSSL 3.5.10, not the dataset's 3.5.7. All 192 labels still held.
- Every endpoint is nginx with OpenSSL. Other TLS stacks, load balancers and middleboxes are not covered.
- SecP384r1MLKEM1024 and MLKEM512 support comes from a HelloRetryRequest, not a completed handshake, because rustls doesn't implement those groups.
