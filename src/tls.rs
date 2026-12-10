//! rustls probes and ScanOnlyVerifier. Owned by WP1.
//!
//! Each probe is one handshake with a restricted client config; success or
//! failure is the answer. The connection is dropped right after the handshake.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};

use crate::hrr;
use crate::keys;
use crate::model::{Grade, GroupClass, Kind, ScanRecord, group_class, group_name, parse_group};
use crate::target::{Connector, NoTls, Target, Url, connect_tcp};

/// Accepts every certificate and signature. The scanner only observes, so it
/// must not fail on a private CA. Never use it outside qday.
#[derive(Debug)]
pub struct ScanOnlyVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for ScanOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub const TLS13_AND_12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
pub const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// The hybrid probe's groups: every ML-KEM group rustls can offer, X25519MLKEM768 first.
/// A server that prefers another answers with a HelloRetryRequest. rustls has no
/// SecP384r1MLKEM1024 or MLKEM512: the hrr module checks those.
pub fn mlkem_groups() -> Vec<&'static dyn SupportedKxGroup> {
    use aws_lc_rs::kx_group::*;
    vec![X25519MLKEM768, SECP256R1MLKEM768, MLKEM768, MLKEM1024]
}

/// The default probe's groups, hybrid first.
pub fn default_groups() -> Vec<&'static dyn SupportedKxGroup> {
    use aws_lc_rs::kx_group::*;
    vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
}

pub fn probe_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ClientConfig> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups;
    let p = Arc::new(p);
    Ok(ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(versions)
        .context("rustls protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ScanOnlyVerifier(p)))
        .with_no_client_auth())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Every ML-KEM group rustls has, TLS 1.3.
    Hybrid,
    X25519,
    P256,
    Tls13,
    /// Browser-like: X25519MLKEM768, X25519, P-256, P-384; key shares for X25519MLKEM768
    /// and X25519 (rustls adds the hybrid's X25519 component as a second share).
    Default,
    /// Classical groups, TLS 1.2 only.
    Tls12,
    /// Lists X25519 and X25519MLKEM768 but sends only an X25519 key share: does the
    /// server ask for the hybrid share or take the classical one?
    ClassicalShare,
    /// One ML-KEM group alone (its TLS code), TLS 1.3. Run only after Hybrid succeeds.
    Only(u16),
}

impl Probe {
    /// The probes every TLS target gets, in order. Only(_) probes follow when Hybrid succeeds.
    pub const ALL: [Probe; 7] = [
        Probe::Hybrid,
        Probe::X25519,
        Probe::P256,
        Probe::Tls13,
        Probe::Default,
        Probe::Tls12,
        Probe::ClassicalShare,
    ];

    pub fn config(self) -> Result<ClientConfig> {
        use aws_lc_rs::kx_group::*;
        match self {
            Probe::Hybrid => probe_config(mlkem_groups(), TLS13_ONLY),
            Probe::X25519 => probe_config(vec![X25519], TLS13_AND_12),
            Probe::P256 => probe_config(vec![SECP256R1], TLS13_AND_12),
            Probe::Tls13 => probe_config(default_groups(), TLS13_ONLY),
            Probe::Default => probe_config(default_groups(), TLS13_AND_12),
            Probe::Tls12 => probe_config(vec![X25519, SECP256R1, SECP384R1], TLS12_ONLY),
            Probe::ClassicalShare => probe_config(vec![X25519, X25519MLKEM768], TLS13_ONLY),
            Probe::Only(code) => {
                let g = mlkem_groups()
                    .into_iter()
                    .find(|g| u16::from(g.name()) == code)
                    .ok_or_else(|| anyhow!("rustls has no group 0x{code:04x}"))?;
                probe_config(vec![g], TLS13_ONLY)
            }
        }
    }
}

/// What a successful handshake showed.
#[derive(Debug, Clone)]
pub struct Handshake {
    pub group: Option<String>,
    pub first_cert: Option<Vec<u8>>,
    /// The server answered the first ClientHello with a HelloRetryRequest.
    pub retried: bool,
}

/// Why a probe failed.
#[derive(Debug)]
pub enum ProbeError {
    /// TCP connect (or the preamble's I/O) failed.
    Connect(anyhow::Error),
    /// The preamble found no TLS offered.
    NoTls(NoTls),
    /// TCP was fine; the TLS handshake failed.
    Handshake(anyhow::Error),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Connect(e) => write!(f, "{e:#}"),
            ProbeError::NoTls(e) => write!(f, "{e}"),
            ProbeError::Handshake(e) => write!(f, "handshake: {e:#}"),
        }
    }
}

pub fn server_name(sni: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(sni.to_string()).map_err(|e| anyhow!("invalid server name {sni:?}: {e}"))
}

/// Run one handshake to completion on a fresh connection from `connect`.
pub fn handshake(connect: &Connector, sni: &str, config: ClientConfig) -> Result<Handshake, ProbeError> {
    let mut sock = connect().map_err(|e| match e.downcast::<NoTls>() {
        Ok(n) => ProbeError::NoTls(n),
        Err(e) => ProbeError::Connect(e),
    })?;
    let name = server_name(sni).map_err(ProbeError::Connect)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| ProbeError::Handshake(e.into()))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| ProbeError::Handshake(e.into()))?;
    }
    let hs = Handshake {
        group: conn.negotiated_key_exchange_group().map(|g| group_name(u16::from(g.name()))),
        first_cert: conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()),
        retried: conn.handshake_kind() == Some(rustls::HandshakeKind::FullWithHelloRetryRequest),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(hs)
}

/// Run every probe against a TLS-based target and build its record.
pub fn scan(target: &Target, kind: Kind, connect: &Connector) -> ScanRecord {
    let mut rec = ScanRecord::new(target.display(), kind, target.tag.clone());
    let run = |probe: Probe| match probe.config() {
        Ok(cfg) => handshake(connect, &target.host, cfg),
        Err(e) => Err(ProbeError::Handshake(e)),
    };
    let mut results = Vec::with_capacity(Probe::ALL.len() + 3);
    for probe in Probe::ALL {
        let r = run(probe);
        // If the preamble refuses TLS or TCP is down, later probes will say the same.
        let stop = matches!(r, Err(ProbeError::NoTls(_)) | Err(ProbeError::Connect(_))) && probe == Probe::Hybrid;
        results.push((probe, r));
        if stop {
            break;
        }
    }
    let tls_answered = matches!(results.first(), Some((Probe::Hybrid, Ok(_) | Err(ProbeError::Handshake(_)))));
    // The hybrid probe names one ML-KEM group. Try each other rustls group alone, so the
    // record lists every one the server supports. A server with none costs no extra probe.
    if let Some((Probe::Hybrid, Ok(h))) = results.first() {
        let found = h.group.clone();
        for g in mlkem_groups() {
            let code = u16::from(g.name());
            if found.as_deref() != Some(group_name(code).as_str()) {
                results.push((Probe::Only(code), run(Probe::Only(code))));
            }
        }
    }
    // rustls can't offer SecP384r1MLKEM1024 or MLKEM512: ask about those without completing
    // a key exchange. The first answer names one; then ask about the rest alone.
    let mut other_mlkem = Vec::new();
    if tls_answered {
        let mut left: Vec<u16> = hrr::GROUPS.to_vec();
        while let Some(g) = hrr::probe(connect, &target.host, &left).ok().flatten() {
            other_mlkem.push(g);
            left.retain(|c| *c != g);
            if left.is_empty() {
                break;
            }
        }
    }
    fill_record(&mut rec, &results, &other_mlkem);
    rec.finish()
}

/// The ML-KEM groups in the order qday lists them.
const MLKEM_ORDER: &[u16] = &[0x11ec, 0x11eb, 0x11ed, 0x0200, 0x0201, 0x0202];

/// `other_mlkem`: ML-KEM groups the rustls probes can't offer that the server selected
/// in a HelloRetryRequest. Support only: no handshake completed with them.
fn fill_record(rec: &mut ScanRecord, results: &[(Probe, Result<Handshake, ProbeError>)], other_mlkem: &[u16]) {
    let get = |p: Probe| results.iter().find(|(q, _)| *q == p).map(|(_, r)| r);
    let ok = |p: Probe| matches!(get(p), Some(Ok(_)));

    if let Some(Err(ProbeError::NoTls(n))) = results.iter().map(|(_, r)| r).find(|r| matches!(r, Err(ProbeError::NoTls(_)))) {
        rec.reachable = true;
        rec.hybrid = Some(false);
        rec.error = Some(n.0.to_string());
        return;
    }

    let any_ok = results.iter().any(|(_, r)| r.is_ok());
    if !any_ok && !other_mlkem.is_empty() {
        // Only groups rustls can't complete, so no certificate to grade.
        let names: Vec<String> = other_mlkem.iter().map(|g| group_name(*g)).collect();
        rec.reachable = true;
        rec.tls13 = Some(true);
        rec.tls12 = Some(false);
        rec.hybrid = Some(true);
        rec.hybrid_groups = names.clone();
        rec.x25519_open = Some(false);
        rec.p256_open = Some(false);
        rec.pq_intolerant = Some(false);
        rec.error = Some(format!(
            "accepts only {}, which qday can't complete a handshake with: certificate not read",
            names.join(" and ")
        ));
        return;
    }
    if !any_ok {
        let tcp_ok = results.iter().any(|(_, r)| matches!(r, Err(ProbeError::Handshake(_))));
        let first_err = results.iter().find_map(|(_, r)| r.as_ref().err()).map(|e| e.to_string());
        if tcp_ok {
            // TCP works but no handshake rustls supports: a red finding in itself.
            rec.reachable = true;
            rec.hybrid = Some(false);
            rec.error = Some(format!("legacy only: {}", first_err.unwrap_or_default()));
        } else {
            rec.error = first_err.or_else(|| Some("unreachable".into()));
        }
        return;
    }

    rec.reachable = true;
    // Every ML-KEM group seen: the hybrid probe's, each one tried alone, and the HelloRetryRequest checks.
    let mut codes: Vec<u16> = other_mlkem.to_vec();
    for (p, r) in results {
        if let (Probe::Hybrid | Probe::Only(_), Ok(h)) = (p, r) {
            codes.extend(h.group.as_deref().and_then(parse_group));
        }
    }
    codes.retain(|c| group_class(*c) == GroupClass::Hybrid);
    codes.sort_by_key(|c| MLKEM_ORDER.iter().position(|o| o == c).unwrap_or(usize::MAX));
    codes.dedup();
    rec.hybrid_groups = codes.iter().map(|c| group_name(*c)).collect();
    rec.hybrid = Some(!codes.is_empty());
    rec.x25519_open = Some(ok(Probe::X25519));
    rec.p256_open = Some(ok(Probe::P256));
    // The ML-KEM probes are TLS 1.3 only too. They matter for a server with no group the
    // Tls13 probe offers (MLKEM768 or SecP256r1MLKEM768 alone).
    rec.tls13 = Some(ok(Probe::Tls13) || !codes.is_empty() || ok(Probe::ClassicalShare));
    rec.tls12 = Some(ok(Probe::Tls12));
    let default_ok = ok(Probe::Default);
    rec.pq_intolerant = Some(!default_ok && (ok(Probe::X25519) || ok(Probe::P256)));
    // Retries. The browser-like probe: did the server need a HelloRetryRequest to pick its group?
    rec.default_retry = match (get(Probe::Default), get(Probe::Tls13)) {
        (Some(Ok(h)), _) | (_, Some(Ok(h))) => Some(h.retried),
        _ => None,
    };
    // A client that lists X25519MLKEM768 but sends only an X25519 share. Asked only of a
    // server that supports X25519MLKEM768; anything else (no handshake, another group) is None.
    rec.retries_to_hybrid = match get(Probe::ClassicalShare) {
        Some(Ok(h)) if codes.contains(&0x11ec) => {
            let g = h.group.as_deref().and_then(parse_group);
            match (h.retried, g) {
                (true, Some(0x11ec)) => Some(true),
                (false, Some(c)) if matches!(group_class(c), GroupClass::Classical | GroupClass::Interim) => Some(false),
                _ => None,
            }
        }
        _ => None,
    };

    let source = [Probe::Default, Probe::X25519, Probe::P256, Probe::Tls13, Probe::Hybrid, Probe::Tls12]
        .into_iter()
        .find_map(|p| match get(p) {
            Some(Ok(h)) => Some(h),
            _ => None,
        });
    if let Some(h) = source {
        rec.default_group = h.group.clone();
        match h.first_cert.as_deref().map(keys::grade_cert_der) {
            Some(Ok((label, grade))) => {
                rec.keys.push(label);
                rec.key_grade = Some(grade);
            }
            Some(Err(e)) => {
                rec.keys.push("unparseable certificate".into());
                rec.key_grade = Some(Grade::Weak);
                rec.error = Some(format!("{e:#}"));
            }
            None => rec.error = Some("server sent no certificate".into()),
        }
    }
    if !default_ok && rec.error.is_none() {
        if let Some(Err(e)) = get(Probe::Default) {
            rec.error = Some(format!("default probe failed: {e}"));
        }
    }
}

/// A plain TCP connector for tls targets.
pub fn plain_connector(target: &Target, timeout: Duration) -> impl Fn() -> Result<TcpStream> + '_ {
    move || connect_tcp(target.connect_host(), target.port, timeout)
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status_line: String,
    pub body: Vec<u8>,
    pub group: Option<String>,
}

const MAX_RESPONSE: u64 = 16 * 1024 * 1024;

/// One HTTP/1.1 GET over rustls, written by hand. No ALPN, so the server answers in HTTP/1.1.
/// Headers go out in order: Host, `extra`, Connection: close.
pub fn https_get(url: &Url, extra: &[(&str, &str)], config: ClientConfig, timeout: Duration) -> Result<HttpResponse> {
    if url.scheme != "https" {
        bail!("only https URLs are supported");
    }
    for (k, v) in extra {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            bail!("header {k:?} has a line break");
        }
    }
    let mut sock = connect_tcp(url.ip.as_deref().unwrap_or(&url.host), url.port, timeout)?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name(&url.host)?)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let host = if url.port == 443 { url.host.clone() } else { format!("{}:{}", url.host, url.port) };
    let mut req = format!("GET {} HTTP/1.1\r\nHost: {}\r\n", url.path, host);
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).context("send request")?;
    tls.flush()?;

    let mut raw = Vec::new();
    match Read::by_ref(&mut tls).take(MAX_RESPONSE).read_to_end(&mut raw) {
        Ok(_) => {}
        // Servers often close without close_notify; what we read is still the response.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(e).context("read response"),
    }
    let group = conn.negotiated_key_exchange_group().map(|g| group_name(u16::from(g.name())));
    let mut resp = parse_http_response(&raw)?;
    resp.group = group;
    Ok(resp)
}

pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("no HTTP header terminator in {} bytes", raw.len()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_string();
    if !status_line.starts_with("HTTP/") {
        bail!("not an HTTP response: {:?}", status_line.chars().take(60).collect::<String>());
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = dechunk(&body)?;
    } else if let Some(len) = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()) {
        body.truncate(len);
    }
    Ok(HttpResponse { status_line, body, group: None })
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("bad chunk header"))?;
        let size_str = String::from_utf8_lossy(&b[..eol]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| anyhow!("bad chunk size {size_str:?}"))?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size {
            bail!("truncated chunk");
        }
        out.extend_from_slice(&b[..size]);
        b = b.get(size + 2..).unwrap_or(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hs(group: &str, cert: Option<&[u8]>) -> Result<Handshake, ProbeError> {
        Ok(Handshake { group: Some(group.into()), first_cert: cert.map(|c| c.to_vec()), retried: false })
    }
    fn hs_retry(group: &str, cert: Option<&[u8]>) -> Result<Handshake, ProbeError> {
        Ok(Handshake { group: Some(group.into()), first_cert: cert.map(|c| c.to_vec()), retried: true })
    }
    fn fail() -> Result<Handshake, ProbeError> {
        Err(ProbeError::Handshake(anyhow!("handshake_failure")))
    }

    fn p256_der() -> Vec<u8> {
        let pem = include_str!("../tests/data/p256.crt");
        x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()).next().unwrap().unwrap().contents
    }

    #[test]
    fn configs_build() {
        for p in Probe::ALL {
            p.config().unwrap();
        }
    }

    #[test]
    fn classic_server() {
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, fail()),
            (Probe::X25519, hs("X25519", Some(&der))),
            (Probe::P256, hs("P-256", Some(&der))),
            (Probe::Tls13, hs("X25519", Some(&der))),
            (Probe::Default, hs("X25519", Some(&der))),
        ];
        fill_record(&mut rec, &results, &[]);
        let rec = rec.finish();
        assert_eq!(rec.hybrid, Some(false));
        assert!(rec.hybrid_groups.is_empty());
        assert_eq!(rec.pq_intolerant, Some(false));
        assert_eq!(rec.keys, vec!["ECDSA P-256".to_string()]);
        assert_eq!(rec.status, crate::model::Status::Red);
    }

    #[test]
    fn records_the_negotiated_mlkem_group() {
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, hs("MLKEM768", Some(&der))),
            (Probe::X25519, fail()),
            (Probe::P256, fail()),
            (Probe::Tls13, fail()),
            (Probe::Default, fail()),
        ];
        fill_record(&mut rec, &results, &[]);
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.hybrid_groups, vec!["MLKEM768".to_string()]);
        // Only the hybrid probe completed, and it is TLS 1.3 only.
        assert_eq!(rec.tls13, Some(true));
        // The P-256 certificate keeps it amber, but the advice is about the key, not TLS 1.3.
        let rec = rec.finish();
        assert!(rec.fix.starts_with("Re-key"), "{}", rec.fix);
    }

    #[test]
    fn hello_retry_request_finds_groups_rustls_lacks() {
        // Accepts only SecP384r1MLKEM1024: every rustls probe fails.
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let all_fail: Vec<_> = Probe::ALL.iter().map(|p| (*p, fail())).collect();
        fill_record(&mut rec, &all_fail, &[0x11ed]);
        let rec = rec.finish();
        assert!(rec.reachable);
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.hybrid_groups, vec!["SecP384r1MLKEM1024".to_string()]);
        assert_eq!(rec.tls13, Some(true));
        assert!(rec.keys.is_empty());
        assert!(rec.error.as_deref().unwrap().contains("certificate not read"));
        assert_eq!(rec.status, crate::model::Status::Amber, "hybrid, but no certificate to grade");

        // SecP384r1MLKEM1024 plus X25519: browsers don't offer the hybrid, so they get X25519.
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, fail()),
            (Probe::X25519, hs("X25519", Some(&der))),
            (Probe::P256, fail()),
            (Probe::Tls13, hs("X25519", Some(&der))),
            (Probe::Default, hs("X25519", Some(&der))),
        ];
        fill_record(&mut rec, &results, &[0x11ed]);
        let rec = rec.finish();
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.hybrid_groups, vec!["SecP384r1MLKEM1024".to_string()]);
        assert!(crate::model::selects_classical(&rec));
        assert_eq!(rec.status, crate::model::Status::Red);
    }

    #[test]
    fn supports_hybrid_but_selects_classical() {
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, hs("X25519MLKEM768", Some(&der))),
            (Probe::X25519, hs("X25519", Some(&der))),
            (Probe::P256, fail()),
            (Probe::Tls13, hs("X25519", Some(&der))),
            (Probe::Default, hs("X25519", Some(&der))),
        ];
        fill_record(&mut rec, &results, &[]);
        let rec = rec.finish();
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.default_group.as_deref(), Some("X25519"));
        assert_eq!(rec.status, crate::model::Status::Red);
        assert!(rec.fix.starts_with("Clients that offer X25519MLKEM768"), "{}", rec.fix);
    }

    #[test]
    fn lists_every_mlkem_group_found() {
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, hs("X25519MLKEM768", Some(&der))),
            (Probe::X25519, fail()),
            (Probe::P256, fail()),
            (Probe::Tls13, hs("X25519MLKEM768", Some(&der))),
            (Probe::Default, hs("X25519MLKEM768", Some(&der))),
            (Probe::Tls12, fail()),
            (Probe::ClassicalShare, hs_retry("X25519MLKEM768", Some(&der))),
            (Probe::Only(0x11eb), fail()),
            (Probe::Only(0x0201), fail()),
            (Probe::Only(0x0202), hs("MLKEM1024", Some(&der))),
        ];
        fill_record(&mut rec, &results, &[0x0200, 0x11ed]);
        // Canonical order, whatever order they were found in.
        assert_eq!(rec.hybrid_groups, ["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM1024"]);
        assert_eq!(rec.tls12, Some(false));
        assert_eq!(rec.default_retry, Some(false));
        assert_eq!(rec.retries_to_hybrid, Some(true));
    }

    #[test]
    fn retry_outcomes() {
        let der = p256_der();
        let base = |default: Result<Handshake, ProbeError>, share: Result<Handshake, ProbeError>| {
            let mut rec = ScanRecord::new("t", Kind::Tls, None);
            let results = vec![
                (Probe::Hybrid, hs("X25519MLKEM768", Some(&der))),
                (Probe::X25519, hs("X25519", Some(&der))),
                (Probe::P256, hs("P-256", Some(&der))),
                (Probe::Tls13, hs("X25519MLKEM768", Some(&der))),
                (Probe::Default, default),
                (Probe::Tls12, hs("X25519", Some(&der))),
                (Probe::ClassicalShare, share),
            ];
            fill_record(&mut rec, &results, &[]);
            rec.finish()
        };
        // Accepts the X25519 share from a client that also lists the hybrid.
        let r = base(hs("X25519MLKEM768", Some(&der)), hs("X25519", Some(&der)));
        assert_eq!(r.retries_to_hybrid, Some(false));
        assert_eq!(r.tls12, Some(true));
        // Prefers P-256 and retries the browser-like client to it (the dataset's RT-02).
        let r = base(hs_retry("P-256", Some(&der)), hs("X25519", Some(&der)));
        assert_eq!(r.default_retry, Some(true));
        assert!(crate::model::selects_classical(&r));
        // Not asked without X25519MLKEM768 support.
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, hs("MLKEM768", Some(&der))),
            (Probe::Default, hs("X25519", Some(&der))),
            (Probe::ClassicalShare, hs("X25519", Some(&der))),
        ];
        fill_record(&mut rec, &results, &[]);
        assert_eq!(rec.retries_to_hybrid, None);
    }

    #[test]
    fn only_probes_build_for_rustls_groups() {
        for g in mlkem_groups() {
            Probe::Only(u16::from(g.name())).config().unwrap();
        }
        assert!(Probe::Only(0x11ed).config().is_err(), "rustls has no SecP384r1MLKEM1024");
    }

    #[test]
    fn hybrid_probe_offers_every_mlkem_group() {
        let names: Vec<u16> = mlkem_groups().iter().map(|g| u16::from(g.name())).collect();
        assert_eq!(names, vec![0x11ec, 0x11eb, 0x0201, 0x0202]);
        for c in names {
            assert_eq!(crate::model::group_class(c), crate::model::GroupClass::Hybrid);
        }
    }

    #[test]
    fn pq_intolerant_takes_keys_from_working_probe() {
        let der = p256_der();
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let results = vec![
            (Probe::Hybrid, fail()),
            (Probe::X25519, hs("X25519", Some(&der))),
            (Probe::P256, fail()),
            (Probe::Tls13, fail()),
            (Probe::Default, fail()),
        ];
        fill_record(&mut rec, &results, &[]);
        assert_eq!(rec.pq_intolerant, Some(true));
        assert_eq!(rec.default_group.as_deref(), Some("X25519"));
        assert_eq!(rec.keys.len(), 1);
    }

    #[test]
    fn unreachable_and_legacy() {
        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        fill_record(&mut rec, &[(Probe::Hybrid, Err(ProbeError::Connect(anyhow!("refused"))))], &[]);
        assert!(!rec.reachable);
        assert_eq!(rec.error.as_deref(), Some("refused"));

        let mut rec = ScanRecord::new("t", Kind::Tls, None);
        let all_fail: Vec<_> = Probe::ALL.iter().map(|p| (*p, fail())).collect();
        fill_record(&mut rec, &all_fail, &[]);
        assert!(rec.reachable);
        assert!(rec.error.as_deref().unwrap().starts_with("legacy only"));
        assert_eq!(rec.clone().finish().status, crate::model::Status::Red);
    }

    #[test]
    fn no_tls() {
        let mut rec = ScanRecord::new("t", Kind::Postgres, None);
        fill_record(&mut rec, &[(Probe::Hybrid, Err(ProbeError::NoTls(NoTls("no TLS"))))], &[]);
        let rec = rec.finish();
        assert!(rec.reachable);
        assert_eq!(rec.error.as_deref(), Some("no TLS"));
        assert_eq!(rec.status, crate::model::Status::Red);
    }

    #[test]
    fn http_parsing() {
        let r = parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhixx").unwrap();
        assert_eq!((r.status_line.as_str(), r.body.as_slice()), ("HTTP/1.1 200 OK", &b"hi"[..]));
        let r = parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.body, b"abcde");
        assert!(parse_http_response(b"SSH-2.0-x\r\n\r\n").is_err());
    }
}
