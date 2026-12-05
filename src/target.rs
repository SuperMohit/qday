//! Endpoint list parser and the TCP connector contract. Owned by WP0.
//!
//! Contract: TLS probes take a `&Connector`, a closure that returns a TcpStream
//! ready for the TLS ClientHello. Protocol preambles (postgres, mysql, smtp) run
//! inside that closure, so tls.rs never needs to know about them.

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::model::Kind;

/// Returns a fresh TCP stream, with any preamble already done.
pub type Connector<'a> = dyn Fn() -> Result<TcpStream> + 'a;

/// A preamble found that the server does not offer TLS ("no TLS", "no STARTTLS").
/// The target is reachable but has no protected key exchange.
#[derive(Debug, Clone)]
pub struct NoTls(pub &'static str);

impl fmt::Display for NoTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NoTls {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: Kind,
    /// Host name: the SNI for TLS kinds, the zone or record name for DNS kinds.
    pub host: String,
    /// Address to connect to instead of resolving host.
    pub ip: Option<String>,
    pub port: u16,
    /// Full URL for jwks targets.
    pub url: Option<String>,
    pub tag: Option<String>,
}

impl Target {
    /// The record's `target` field, for example `api.example.com@10.0.0.5:443`.
    pub fn display(&self) -> String {
        let hp = match &self.ip {
            Some(ip) => format!("{}@{}:{}", self.host, bracket(ip), self.port),
            None => format!("{}:{}", bracket(&self.host), self.port),
        };
        match self.kind {
            Kind::Tls => hp,
            Kind::Postgres => format!("postgres://{hp}"),
            Kind::Mysql => format!("mysql://{hp}"),
            Kind::Smtp => format!("smtp://{hp}"),
            Kind::Ssh => format!("ssh://{hp}"),
            Kind::Jwks => format!("jwks:{}", self.url.as_deref().unwrap_or(&self.host)),
            Kind::Dnssec => format!("dnssec:{}", self.host),
            Kind::Dkim => format!("dkim:{}", self.host),
            Kind::K8sSecret => format!("k8s:{}", self.host),
        }
    }

    /// Where to connect: the ip if given, else the host.
    pub fn connect_host(&self) -> &str {
        self.ip.as_deref().unwrap_or(&self.host)
    }
}

fn bracket(h: &str) -> String {
    if h.contains(':') { format!("[{h}]") } else { h.to_string() }
}

fn default_port(kind: Kind) -> u16 {
    match kind {
        Kind::Postgres => 5432,
        Kind::Mysql => 3306,
        Kind::Smtp => 25,
        Kind::Ssh => 22,
        _ => 443,
    }
}

/// Parse a whole endpoint list. Errors name the line number.
pub fn parse_endpoints(text: &str) -> Result<Vec<Target>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(t) = parse_line(line).with_context(|| format!("endpoint list line {}", i + 1))? {
            out.push(t);
        }
    }
    Ok(out)
}

/// Parse one line. Ok(None) for blank lines and comments.
pub fn parse_line(line: &str) -> Result<Option<Target>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    // A trailing "#tag=<name>" labels the row; anything else after '#' is a comment.
    let (body, tag) = match line.find('#') {
        Some(i) => {
            let rest = line[i + 1..].trim();
            let tag = rest
                .strip_prefix("tag=")
                .map(|t| t.split_whitespace().next().unwrap_or("").to_string())
                .filter(|t| !t.is_empty());
            (line[..i].trim(), tag)
        }
        None => (line, None),
    };
    if body.is_empty() {
        return Ok(None);
    }

    let schemes: &[(&str, Kind)] = &[
        ("postgres://", Kind::Postgres),
        ("postgresql://", Kind::Postgres),
        ("mysql://", Kind::Mysql),
        ("smtp://", Kind::Smtp),
        ("ssh://", Kind::Ssh),
    ];
    for (prefix, kind) in schemes {
        if let Some(rest) = body.strip_prefix(prefix) {
            let rest = rest.trim_end_matches('/');
            let (host, ip, port) = parse_host_ip_port(rest, default_port(*kind))?;
            return Ok(Some(Target { kind: *kind, host, ip, port, url: None, tag }));
        }
    }
    if let Some(url) = body.strip_prefix("jwks:") {
        let u = parse_url(url)?;
        if u.scheme != "https" {
            bail!("jwks targets must use https: {url}");
        }
        return Ok(Some(Target {
            kind: Kind::Jwks,
            host: u.host,
            ip: u.ip,
            port: u.port,
            url: Some(url.to_string()),
            tag,
        }));
    }
    for (prefix, kind) in [("dnssec:", Kind::Dnssec), ("dkim:", Kind::Dkim)] {
        if let Some(name) = body.strip_prefix(prefix) {
            let name = name.trim().trim_end_matches('.');
            check_dns_name(name)?;
            return Ok(Some(Target { kind, host: name.to_string(), ip: None, port: 53, url: None, tag }));
        }
    }
    if body.contains("://") {
        bail!("unknown scheme in {body:?}");
    }
    let (host, ip, port) = parse_host_ip_port(body, 443)?;
    Ok(Some(Target { kind: Kind::Tls, host, ip, port, url: None, tag }))
}

/// Names go to `dig` as one argument; allow only DNS characters so nothing reads as a flag.
fn check_dns_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('-')
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("invalid DNS name {name:?}");
    }
    Ok(())
}

/// `host`, `host:port`, `host@ip`, `host@ip:port`, with `[v6]` brackets allowed.
pub fn parse_host_ip_port(s: &str, default: u16) -> Result<(String, Option<String>, u16)> {
    let (host_part, addr_part) = match s.split_once('@') {
        Some((h, a)) => (h, Some(a)),
        None => (s, None),
    };
    let (host, ip, port) = match addr_part {
        Some(a) => {
            let (ip, port) = split_port(a, default)?;
            (host_part.to_string(), Some(ip), port)
        }
        None => {
            let (h, port) = split_port(host_part, default)?;
            (h, None, port)
        }
    };
    if host.is_empty() || ip.as_deref() == Some("") {
        bail!("missing host in {s:?}");
    }
    if host.starts_with('-') || host.contains(char::is_whitespace) {
        bail!("invalid host {host:?}");
    }
    Ok((host, ip, port))
}

fn split_port(s: &str, default: u16) -> Result<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or_else(|| anyhow!("unclosed [ in {s:?}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().with_context(|| format!("bad port in {s:?}"))?,
            None if after.is_empty() => default,
            None => bail!("unexpected text after ] in {s:?}"),
        };
        return Ok((h.to_string(), port));
    }
    match s.rsplit_once(':') {
        // A bare IPv6 address has several colons; treat it as host only.
        Some((h, _)) if h.contains(':') => Ok((s.to_string(), default)),
        Some((h, p)) => Ok((h.to_string(), p.parse().with_context(|| format!("bad port in {s:?}"))?)),
        None => Ok((s.to_string(), default)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub ip: Option<String>,
    pub port: u16,
    pub path: String,
}

/// Minimal http(s) URL parser: `https://host[@ip][:port]/path?query`.
pub fn parse_url(s: &str) -> Result<Url> {
    let (scheme, rest) = s.split_once("://").ok_or_else(|| anyhow!("not a URL: {s:?}"))?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => bail!("unsupported URL scheme {scheme:?}"),
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest[i..].starts_with('/') => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let (host, ip, port) = parse_host_ip_port(authority, default)?;
    if path.contains(|c: char| c.is_whitespace() || c.is_control()) {
        bail!("URL path has whitespace or control characters");
    }
    Ok(Url { scheme, host, ip, port, path })
}

/// Resolve and connect with a timeout, then set read and write timeouts.
pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolve {host}:{port}"))?
        .collect();
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                s.set_nodelay(true).ok();
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => anyhow!(e).context(format!("connect {host}:{port}")),
        None => anyhow!("resolve {host}:{port}: no addresses"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> Target {
        parse_line(s).unwrap().unwrap()
    }

    #[test]
    fn skips_blank_and_comments() {
        assert!(parse_line("").unwrap().is_none());
        assert!(parse_line("   ").unwrap().is_none());
        assert!(parse_line("# hello").unwrap().is_none());
    }

    #[test]
    fn tls_defaults_and_tags() {
        let t = one("example.com");
        assert_eq!((t.kind, t.host.as_str(), t.port, t.ip.clone()), (Kind::Tls, "example.com", 443, None));
        assert_eq!(t.display(), "example.com:443");
        let t = one("example.com:8443 #tag=edge");
        assert_eq!((t.port, t.tag.as_deref()), (8443, Some("edge")));
        let t = one("example.com:8443 # just a note");
        assert_eq!(t.tag, None);
    }

    #[test]
    fn host_at_ip() {
        let t = one("api.example.com@10.0.0.5:443 #tag=origin");
        assert_eq!(t.host, "api.example.com");
        assert_eq!(t.ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(t.connect_host(), "10.0.0.5");
        assert_eq!(t.display(), "api.example.com@10.0.0.5:443");
        assert_eq!(t.tag.as_deref(), Some("origin"));
        let t = one("other.name@127.0.0.1:8444");
        assert_eq!((t.host.as_str(), t.connect_host(), t.port), ("other.name", "127.0.0.1", 8444));
    }

    #[test]
    fn schemes() {
        let t = one("postgres://db.internal@127.0.0.1:5416");
        assert_eq!((t.kind, t.port), (Kind::Postgres, 5416));
        assert_eq!(t.display(), "postgres://db.internal@127.0.0.1:5416");
        assert_eq!(one("postgres://db").port, 5432);
        assert_eq!(one("mysql://db").port, 3306);
        assert_eq!(one("smtp://mx:2525").kind, Kind::Smtp);
        assert_eq!(one("smtp://mx").port, 25);
        assert_eq!(one("ssh://h:2222").kind, Kind::Ssh);
        assert_eq!(one("ssh://h").port, 22);
    }

    #[test]
    fn key_only_kinds() {
        let t = one("jwks:https://localhost:8445/.well-known/jwks.json #tag=auth");
        assert_eq!((t.kind, t.port, t.host.as_str()), (Kind::Jwks, 8445, "localhost"));
        assert_eq!(t.display(), "jwks:https://localhost:8445/.well-known/jwks.json");
        let t = one("dnssec:example.com.");
        assert_eq!((t.kind, t.host.as_str()), (Kind::Dnssec, "example.com"));
        let t = one("dkim:sel._domainkey.example.com");
        assert_eq!(t.kind, Kind::Dkim);
        assert!(parse_line("dnssec:-x").is_err());
        assert!(parse_line("jwks:http://x/").is_err());
    }

    #[test]
    fn ipv6() {
        let t = one("[::1]:8443");
        assert_eq!((t.host.as_str(), t.port), ("::1", 8443));
        assert_eq!(t.display(), "[::1]:8443");
    }

    #[test]
    fn errors() {
        assert!(parse_line("host:notaport").is_err());
        assert!(parse_line("ftp://x").is_err());
        assert!(parse_line("@1.2.3.4").is_err());
        let e = parse_endpoints("ok.com\nbad:port\n").unwrap_err();
        assert!(format!("{e:#}").contains("line 2"));
    }

    #[test]
    fn urls() {
        let u = parse_url("https://h.example:8443/a/b?c=d").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.path.as_str()), ("h.example", 8443, "/a/b?c=d"));
        let u = parse_url("https://h.example").unwrap();
        assert_eq!((u.port, u.path.as_str()), (443, "/"));
        let u = parse_url("https://h@127.0.0.1:9/x").unwrap();
        assert_eq!(u.ip.as_deref(), Some("127.0.0.1"));
        assert!(parse_url("https://h/a b").is_err());
    }
}
