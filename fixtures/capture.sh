#!/usr/bin/env bash
# Record a fixture's traffic without sudo: tcpdump runs inside the fixture's own
# network namespace, so both directions of each connection share one address pair.
#   fixtures/capture.sh start tls-classic 8443 data/before.pcap
#   SSLKEYLOGFILE=data/keys.log qday send --url https://localhost:8443/demo
#   fixtures/capture.sh stop
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
name=qday-capture
case "${1:-}" in
  start)
    svc="$2" port="$3" out="$4"
    mkdir -p "$(dirname "$out")"
    dir="$(cd "$(dirname "$out")" && pwd)"
    docker build -q -t qday-fixture-capture "$here/capture" >/dev/null
    cid="$(docker compose -f "$here/compose.yml" ps -q "$svc")"
    [ -n "$cid" ] || { echo "fixture $svc is not running" >&2; exit 1; }
    docker rm -f "$name" >/dev/null 2>&1 || true
    # --immediate-mode: without it libpcap buffers packets in the kernel ring and
    # tcpdump exits on SIGTERM before writing them.
    docker run -d --name "$name" --network "container:$cid" --cap-add NET_RAW --cap-add NET_ADMIN \
      -v "$dir:/out" qday-fixture-capture --immediate-mode -Z root -i eth0 -U \
      -w "/out/$(basename "$out")" "tcp port $port" >/dev/null
    for _ in $(seq 1 100); do docker logs "$name" 2>&1 | grep -q "listening on" && break; sleep 0.1; done
    echo "capturing $svc port $port to $out"
    ;;
  stop)
    docker stop -t 3 "$name" >/dev/null
    docker logs "$name" 2>&1 | grep "packets captured" || true
    docker rm "$name" >/dev/null
    ;;
  *) echo "usage: $0 start <service> <port> <out.pcap> | stop" >&2; exit 1 ;;
esac
