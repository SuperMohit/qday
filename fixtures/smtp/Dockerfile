# Postfix on Debian 13 (OpenSSL 3.5), STARTTLS with groups limited to X25519.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN postconf -e \
      'myhostname=smtp.qday.local' 'mydestination=' 'inet_interfaces=all' 'inet_protocols=ipv4' \
      'smtpd_tls_cert_file=/certs/p256.crt' 'smtpd_tls_key_file=/certs/p256.key' \
      'smtpd_tls_security_level=may' 'tls_eecdh_auto_curves=X25519' 'tls_ffdhe_auto_groups=' \
      'maillog_file=/dev/stdout' \
 && newaliases
EXPOSE 25
CMD ["postfix", "start-fg"]
