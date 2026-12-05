# tcpdump for capturing fixture traffic from inside a fixture's network namespace.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["tcpdump"]
