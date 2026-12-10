# qday

One Rust CLI that inventories where you rely on public-key cryptography (TLS, PostgreSQL, MySQL, SMTP, SSH, JWKS, DNSSEC, DKIM, Kubernetes TLS secrets, code and Git history) and shows what a Q-Day attacker would read or forge. The design spec (`spec.md`) is kept outside this repository.

Every subcommand reads and writes plain files. Exit codes: 0 for success, 1 for an error, 2 when `--fail-on` matches.

## Sample dashboard

`qday report` writes one static HTML page. These screenshots come from a local staging lab with fake data: an edge proxy, an origin server, PostgreSQL, an SSH bastion, a JWKS endpoint, two public DNSSEC and DKIM records, and a small app repo with weak settings. The right-hand image is the same lab after enabling X25519MLKEM768 on the origin and re-keying it to P-384.

| Before: 50% hybrid, origin red | After the fix: 75% hybrid, origin green |
|---|---|
| [![qday dashboard before the fix](docs/report-before.png)](docs/report-before.png) | [![qday dashboard after the fix](docs/report-after.png)](docs/report-after.png) |

## Build and test

```sh
cargo build --release
cargo test                          # unit tests plus the fixture-free CLI tests in tests/cli.rs
```

Requires stable Rust, CMake and a C compiler (for aws-lc-rs). There's no OpenSSL dependency in the binary.

Runtime tools: `tshark` (decrypt, coverage), `dig` (dnssec, dkim), `kubectl` (k8s), `git` (code --history).

On macOS, install tshark from the official Wireshark app (`brew install --cask wireshark-app`, or the .dmg from wireshark.org) rather than `brew install wireshark`. The formula has no prebuilt bottles for older macOS releases, so it compiles from source. qday only reads captures, so it doesn't need the ChmodBPF helper. Tested with tshark 4.4 and 5.0.

## Fixtures (acceptance tests 2 to 8)

```sh
fixtures/make-certs.sh
docker compose -f fixtures/compose.yml up -d --build
fixtures/check.sh                   # scans every fixture and compares with fixtures/expected.txt
```

nginx, Postfix and OpenSSH are built from Debian 13, which links OpenSSL 3.5. The `tls-groups` fixture (ports 8450 to 8456) has one nginx server for each ML-KEM group alone, one that supports X25519MLKEM768 but prefers X25519, and one whose only hybrid is SecP384r1MLKEM1024. Postgres is pinned to `-trixie` tags. `check.sh` prints the libssl version in each image. The MySQL fixture listens on 3307, because 3306 is often taken by a local MySQL.

The before-and-after demo against the fixtures needs no sudo. `fixtures/capture.sh` runs tcpdump inside the fixture's network namespace:

```sh
fixtures/capture.sh start tls-classic 8443 data/before.pcap
SSLKEYLOGFILE=data/keys.log qday send --url https://localhost:8443/demo
fixtures/capture.sh stop
fixtures/capture.sh start tls-hybrid 8444 data/after.pcap
SSLKEYLOGFILE=data/keys.log qday send --url https://localhost:8444/demo
fixtures/capture.sh stop
qday decrypt --pcap data/before.pcap --keylog data/keys.log     # DECRYPTED, shows the fake token
qday decrypt --pcap data/after.pcap --keylog data/keys.log      # PROTECTED
```

Validate a CBOM against the official CycloneDX 1.6 schema (acceptance test 12; uses a cached Python virtualenv, so qday needs no extra crate):

```sh
tests/validate-cbom.sh data/cbom.json
```

## Commands

```sh
qday scan --endpoints data/endpoints.txt --out data/results.json [--fail-on red|classical-open] [--jobs 8]
qday k8s --out data/k8s.json
qday code --repos ../svc-a ../svc-b [--history] --out data/code.json
qday report --in data/*.json --out web/index.html
qday cbom --in data/*.json --out data/cbom.json
qday diff --old last-week.json --new data/results.json [--fail-on new-red]

# Q-Day simulation: harvest now, decrypt later
sudo tcpdump -i lo0 -w data/before.pcap port 8443        # terminal 1 (use -i any on Linux)
SSLKEYLOGFILE=data/keys.log qday send --url https://localhost:8443/demo
qday decrypt --pcap data/before.pcap --keylog data/keys.log [--broken x25519,p256,p384]
qday coverage --pcap data/merged.pcap                    # mergecap -w data/merged.pcap data/*.pcap
qday ready --pcap data/merged.pcap [--fail-on would-block]

qday ledger --access-log access.log --group-field 9 --bytes-field 10
qday forge --staging --key staging-p256.pem --claims '{"sub":"admin"}' [--url https://staging-api/...]
```

See [data/endpoints.example.txt](data/endpoints.example.txt) for the endpoint-list format.

### Requiring hybrid key exchange

Enabling X25519MLKEM768 protects the clients that offer it. Clients that offer only X25519 or P-256 stay classical until the server refuses them, either in its own config or with a runtime block such as Shirudo's `tls-pqc-kex` upatch. Requiring hybrid removes key exchanges and adds none, so check who would break first:

1. `qday ready --pcap traffic.pcap` reads the ClientHellos and sorts each server's sessions by what the client offered: **hybrid** (already negotiated), **server fix** (the client offered hybrid and the server chose classical; enabling hybrid fixes it and blocks no one), **would block** (the client offered no hybrid group and the server answered with a classical one), and **refused** (the client offered no hybrid group and got no ServerHello: the server already turns it away, or the capture missed the reply). It lists the would-block and refused clients by address with the groups they offered. `--fail-on would-block` exits 2 if any session would be blocked; refused sessions don't count, because requiring hybrid changes nothing for them. Only clients that appear in the capture are counted, so capture over a full business cycle.
2. Once a server requires hybrid, `qday scan --fail-on classical-open` checks that it does: it exits 2 while any reachable key-exchange target has no hybrid group, still completes a handshake with X25519 alone or P-256 alone, or picks a classical group for a client that offers both. `--fail-on red` does not catch a server that negotiates hybrid with hybrid clients but still accepts classical-only ones; those are amber.

Certificates and signatures are a separate migration; neither check looks at them.

"Hybrid" in qday means the key exchange includes ML-KEM. For each TLS target, the scan records in `hybrid_groups` every ML-KEM group the server supports. A probe that offers every ML-KEM group rustls has (X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024) finds the first. If it succeeds, qday tries each of the others alone; a server without ML-KEM costs no extra probes. rustls can't offer SecP384r1MLKEM1024 or MLKEM512, so for those qday sends a ClientHello that lists them with no key share and reads the group from the server's HelloRetryRequest. That shows support without completing a handshake, so a server that accepts only those groups is amber: qday can't read its certificate. For SSH, `hybrid_groups` lists every ML-KEM or sntrup761 method the server offers. The CBOM and the report show these names. `ready`, `coverage`, `decrypt` and `ledger` read all six ML-KEM groups from captures and logs.

The scan also records `tls12` (a TLS 1.2 handshake with a classical group succeeds) and two retry results:

- `default_retry`: the server answered the browser-like client with a HelloRetryRequest before choosing `default_group`. With a classical `default_group`, the server pushed a client that offered hybrid over to classical.
- `retries_to_hybrid`: a client that lists X25519MLKEM768 but sends only an X25519 key share. `true`: the server asks for the hybrid share. `false`: it accepts the X25519 share, so such clients get classical. Asked only of servers that support X25519MLKEM768.

These fields are informational and don't change the status. A TLS target gets 8 connections, and up to 4 more for the ML-KEM groups it supports.

Supporting a hybrid group is not the same as choosing it. The scan's default probe offers what a browser does (X25519MLKEM768, X25519, P-256, P-384) and records the server's choice in `default_group`. A TLS server that supports ML-KEM but picks a classical group for that client is red: clients that offer both, which is most of them, get no ML-KEM. This happens when the server lists X25519 ahead of X25519MLKEM768 in its preference order, or when its only hybrid is one browsers don't offer, such as SecP384r1MLKEM1024. The report lists these servers, and coverage doesn't count them. From a capture, `qday ready` shows the same thing per real client as **server fix**.

### Checked against an independent dataset

In December 2026, qday's TLS scan was scored against the [PQC TLS Key-Exchange Regression Dataset](https://huggingface.co/datasets/securagenai/pqc-tls-benchmark-dataset) v2.0.0 (Feretzakis and Papaspyridis, [arXiv:2612.05462](https://arxiv.org/abs/2612.05462), data under CC BY 4.0). Its ground truth covers 16 nginx endpoints with 12 questions each, 192 answers in all: support for each ML-KEM group, TLS 1.2 and TLS 1.3, the group a browser-like client gets, and HelloRetryRequest behaviour.

The endpoints were rebuilt from the dataset's group, protocol and cipher settings on the fixture nginx image (OpenSSL 3.5.10). Before scoring, every label was derived again with `openssl s_client` from the dataset's client profiles; all 192 matched. qday answered 190 correctly. Both misses are on the endpoint that speaks only TLS 1.2. The dataset's browser-like client offers only TLS 1.3 and records a failure. qday's falls back to TLS 1.2, as browsers do, and records a classical group. Full results by endpoint and question: [docs/dataset-check.md](docs/dataset-check.md).

## Post-quantum status by area (December 2026)

What qday can tell you to fix today, and what has no post-quantum option yet. Key exchange protects confidentiality and faces harvest-now, decrypt-later, so it moved first. Signatures matter only once a quantum computer exists, and post-quantum signatures are large, so most protocols are still waiting.

Migration status: 🟢 moved, deploy now · 🟡 partial or just started · 🔴 no deployable option yet · ⛔ can't be migrated, rotate instead
Risk: 🔥 harvest-now (traffic or ciphertext recorded today can be read later) · ⏳ forgery after Q-Day only

| | Area | qday kind | Status | Risk | What to do now |
|---|---|---|---|---|---|
| 🟢 | TLS key exchange | `tls` | Hybrid X25519MLKEM768 widely deployed (OpenSSL 3.5, Go 1.24+, rustls, browsers) | 🔥 | Enable X25519MLKEM768 |
| 🟢 | SSH key exchange | `ssh` | `mlkem768x25519-sha256` is the default since OpenSSH 10 | 🔥 | Upgrade OpenSSH |
| 🟢 | PostgreSQL | `postgres` | Supported in PostgreSQL 18 (`ssl_groups`) | 🔥 | Upgrade to 18 |
| 🟢 | MySQL, SMTP | `mysql`, `smtp` | Works when the server is built against OpenSSL 3.5+ | 🔥 | Rebuild or upgrade |
| 🟢 | Kubernetes API traffic | — | Go 1.24 enables hybrid by default (Kubernetes 1.33+) | 🔥 | Upgrade the cluster |
| 🟢 | SOPS/age secrets (current files) | `code` | age 1.3.0 added hybrid `age1pq1…` recipients; SOPS 3.12+ reportedly supports them | 🔥 | Add a post-quantum recipient, then `sops rotate` |
| ⛔ | SOPS/age secrets in Git history | `code --history` | Old commits stay encrypted to X25519 in every clone | 🔥 already harvested | Rotate the secrets themselves ([why](#why-sops-secrets-in-git-history-cant-be-migrated)) |
| ⛔ | Traffic already recorded | `decrypt` | Classical sessions captured in the past stay readable | 🔥 already harvested | Nothing fixes the past; enable hybrid now |
| 🔴 | WireGuard | `code` (`wg-no-psk`) | Protocol has no post-quantum mode by design; a pre-shared key is the stopgap | 🔥 | Set a PSK per peer, or run Rosenpass |
| 🔴 | Public TLS certificates | `tls` | No public CA issues post-quantum certificates. Chrome and Apple chose Merkle Tree Certificates; Let's Encrypt plans production in 2027, Chrome targets Q3 2027 | ⏳ | Wait; P-384 or RSA 3072 as a stopgap |
| 🟡 | Internal and Kubernetes certificates | `k8s` | OpenSSL 3.5 issues ML-DSA certificates; Go `crypto/x509` support is landing (1.26 or 1.27), so Kubernetes can't use them yet; no PQC in OpenShift FIPS mode | ⏳ | Pilot with non-Go services |
| 🔴 | SSH host and user keys | `ssh` | IETF drafts only (`ssh-mldsa44-ed25519@openssh.com`); no OpenSSH release ships them | ⏳ | Wait |
| 🟡 | JWT/JWKS | `jwks`, `code` | RFC 9964 (May 2026) registers ML-DSA-44/65/87 for JOSE; library support is thin | ⏳ | Plan ML-DSA; check your JWT libraries |
| 🔴 | DKIM | `dkim` | Drafts only: DKIM2 draft-08 (`mldsa44`) and an individual DKIM1 draft | ⏳ | Wait; DKIM keys are easy to rotate |
| 🟡 | DNSSEC | `dnssec` | IANA assigned algorithm 18 (ML-DSA-44); Cloudflare 1.1.1.1 validates it since September 2026; spec is still a draft and the root isn't signed with it. qday grades algorithm 18 green and caps classical algorithms at amber | ⏳ | Wait for signer support |

### Why SOPS secrets in Git history can't be migrated

1. Every clone already holds the ciphertext: forks, mirrors, CI caches and former employees' laptops. Each is a harvest-now copy, encrypted to X25519, that can't be recalled.
2. Re-encrypting to a post-quantum recipient adds a new commit. The old commits keep the X25519 version.
3. Rewriting history doesn't reach copies that were already cloned.
4. So the fix is to rotate the secrets (database passwords, API keys). Then an old secret decrypted later is worthless. This is what qday's `age-in-history` rule finds.
5. Use `sops rotate`, not `sops updatekeys`: by user reports, `updatekeys` keeps the same data key.

Sources: [Cloudflare post-quantum DNSSEC](https://blog.cloudflare.com/post-quantum-dnssec-1111) · [draft-hoffman-pq-dnssec-considerations](https://datatracker.ietf.org/doc/draft-hoffman-pq-dnssec-considerations/) · [Let's Encrypt post-quantum plans](https://letsencrypt.org/2026/06/03/pq-certs) · [Chrome Merkle Tree Certificates](https://postquantum.com/security-pqc/googles-merkle-tree-mtc-https/) · [Apple MTC policy](https://postquantum.com/security-pqc/apple-mtc-policy-post-quantum/) · [draft-sfluhrer-ssh-mldsa](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-08.html) · [draft-miller-sshm-composite-sigs](https://www.ietf.org/archive/id/draft-miller-sshm-composite-sigs-01.html) · [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) · [draft-buck-dkim-pq-dkim1](https://datatracker.ietf.org/doc/draft-buck-dkim-pq-dkim1/) · [DKIM2 draft 08](https://www.suped.com/blog/dkim2-draft-08-revises-post-quantum-signing-and-verification-rules) · [Tailscale on post-quantum WireGuard](https://tailscale.com/kb/1460/post-quantum-cryptography) · [Post-quantum age](https://words.filippo.io/post-quantum-age/) · [age](https://github.com/FiloSottile/age) · [sops issue #2057](https://github.com/getsops/sops/issues/2057) · [Kubernetes PQC](https://www.kubernetes.dev/blog/2025/07/18/pqc-in-k8s/) · [Red Hat OpenShift PQC](https://access.redhat.com/security/pqc/openshift)

## Safety

- Get security-team approval before scanning, capturing or reading cluster secrets. Scan only the targets in the endpoint list.
- `ScanOnlyVerifier` accepts any certificate. It lives only in `src/tls.rs` and must not be reused outside qday.
- SSH stops after KEXINIT. Database and mail probes stop after the TLS handshake. qday never writes to a scanned system.
- `send` sends only a fake token and fake customer data. `forge` refuses to run without `--staging`.
- `k8s` never deserializes `tls.key`. `code` records rule, file and line, never the matched text.
- `decrypt` refuses hybrid sessions even though the key log could decrypt them; that refusal is the attacker model. `decrypt` and `forge` print SIMULATION banners.
- Delete `keys.log`, captures and forged tokens after the demo.
