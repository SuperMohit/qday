//! tshark runs, decrypt and coverage. Owned by WP6.
//!
//! decrypt is a SIMULATION. The key log could decrypt every session; refusing
//! the hybrid ones is a deliberate rule that matches the attacker model.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::model::{GROUPS, GroupClass, group_class, group_name, parse_group};

pub const DECRYPT_BANNER: &str =
    "SIMULATION: session keys from our own client stand in for a future break of X25519 and P-256.";

/// Separates repeated occurrences of a field (header lines can hold commas).
const AGG: &str = "\u{1f}";

pub(crate) fn tshark(args: &[&str]) -> Result<String> {
    let out = match Command::new("tshark").args(args).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("tshark not found; install Wireshark's command-line tools")
        }
        Err(e) => return Err(e).context("run tshark"),
    };
    if !out.status.success() {
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        bail!("tshark exited with {}", out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What a ServerHello chose: a known code, or the raw text tshark printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Group {
    Code(u16),
    Raw(String),
}

impl Group {
    pub fn name(&self) -> String {
        match self {
            Group::Code(c) => format!("{} ({c})", group_name(*c)),
            Group::Raw(s) => format!("unknown ({s})"),
        }
    }
}

fn pass1(pcap: &Path) -> Result<String> {
    let p = pcap.to_string_lossy();
    tshark(&[
        "-r", &p, "-Y", "tls.handshake.type == 2", "-T", "fields",
        "-e", "tcp.stream",
        "-e", "tls.handshake.extensions_key_share_group",
        "-e", "tls.handshake.server_named_curve",
    ])
}

/// Parse pass 1: stream, key-share group (TLS 1.3), named curve (TLS 1.2).
/// A stream with several ServerHellos (HelloRetryRequest) keeps the last.
pub fn parse_pass1(out: &str) -> BTreeMap<u64, Group> {
    let mut m = BTreeMap::new();
    for line in out.lines() {
        let mut f = line.split('\t');
        let Some(stream) = f.next().and_then(|s| s.trim().parse::<u64>().ok()) else { continue };
        let ks = f.next().unwrap_or("");
        let nc = f.next().unwrap_or("");
        let field = if !ks.trim().is_empty() { ks } else { nc };
        // Several occurrences arrive comma-separated; the last is the final ServerHello.
        let Some(v) = field.split(',').map(str::trim).filter(|s| !s.is_empty()).next_back() else { continue };
        let g = parse_group(v).map(Group::Code).unwrap_or_else(|| Group::Raw(v.to_string()));
        m.insert(stream, g);
    }
    m
}

/// Parse pass 2: stream, method, uri, header lines (joined with AGG).
pub fn parse_pass2(out: &str) -> BTreeMap<u64, Vec<String>> {
    let mut m: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let Some(stream) = f.first().and_then(|s| s.trim().parse::<u64>().ok()) else { continue };
        let lines = m.entry(stream).or_default();
        let (method, uri) = (f.get(1).copied().unwrap_or(""), f.get(2).copied().unwrap_or(""));
        if !method.is_empty() {
            lines.push(format!("{method} {uri}"));
        }
        if let Some(h) = f.get(3) {
            lines.extend(h.split(AGG).map(|l| l.trim_end_matches(['\r', '\n']).replace("\\r\\n", "")).filter(|l| !l.is_empty()));
        }
    }
    m
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Decrypted,
    Protected,
    ProtectedInterim,
    Unknown,
}

/// The attacker model. Hybrid groups are never decrypted, whatever --broken says.
pub fn verdict(g: &Group, broken: &[String]) -> Verdict {
    let Group::Code(c) = g else { return Verdict::Unknown };
    let key = GROUPS.iter().find(|x| x.0 == *c).and_then(|x| x.3);
    match group_class(*c) {
        GroupClass::Hybrid => Verdict::Protected,
        GroupClass::Unknown => Verdict::Unknown,
        class => {
            if key.is_some_and(|k| broken.iter().any(|b| b == k)) {
                Verdict::Decrypted
            } else if class == GroupClass::Interim {
                Verdict::ProtectedInterim
            } else {
                Verdict::Protected
            }
        }
    }
}

pub fn check_broken(broken: &[String]) -> Result<Vec<String>> {
    let allowed: Vec<&str> = GROUPS.iter().filter_map(|g| g.3).collect();
    let mut out = Vec::new();
    for b in broken {
        let b = b.trim().to_ascii_lowercase().replace('-', "");
        if !allowed.contains(&b.as_str()) {
            bail!("--broken accepts {} (hybrid groups cannot be broken in this simulation); got {b:?}", allowed.join(", "));
        }
        out.push(b);
    }
    Ok(out)
}

pub fn decrypt(pcap: &Path, keylog: &Path, broken: &[String]) -> Result<()> {
    let broken = check_broken(broken)?;
    println!("{DECRYPT_BANNER}");
    println!("Broken groups: {}\n", broken.join(", "));
    if !keylog.exists() {
        bail!("key log {} not found", keylog.display());
    }
    let sessions = parse_pass1(&pass1(pcap)?);
    let p = pcap.to_string_lossy();
    let kl = format!("tls.keylog_file:{}", keylog.to_string_lossy());
    let agg = format!("aggregator={AGG}");
    let requests = parse_pass2(&tshark(&[
        "-r", &p, "-o", &kl, "-Y", "http.request", "-T", "fields", "-E", "occurrence=a", "-E", &agg,
        "-e", "tcp.stream", "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.request.line",
    ])?);

    if sessions.is_empty() {
        println!("No TLS ServerHello found in {}.", pcap.display());
        return Ok(());
    }
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for (stream, g) in &sessions {
        let v = verdict(g, &broken);
        match v {
            Verdict::Decrypted => {
                println!("stream {stream}  {}  DECRYPTED", g.name());
                match requests.get(stream) {
                    Some(lines) if !lines.is_empty() => {
                        for l in lines {
                            println!("    {l}");
                        }
                    }
                    _ => println!("    (no HTTP request in this stream)"),
                }
            }
            Verdict::Protected => println!("stream {stream}  {}  PROTECTED", g.name()),
            Verdict::ProtectedInterim => println!("stream {stream}  {}  PROTECTED (interim)", g.name()),
            Verdict::Unknown => println!("stream {stream}  {}  UNKNOWN", g.name()),
        }
        *tally.entry(match v {
            Verdict::Decrypted => "decrypted",
            Verdict::Unknown => "unknown",
            _ => "protected",
        })
        .or_default() += 1;
    }
    println!(
        "\n{} session(s): {} decrypted, {} protected, {} unknown. (SIMULATION)",
        sessions.len(),
        tally.get("decrypted").unwrap_or(&0),
        tally.get("protected").unwrap_or(&0),
        tally.get("unknown").unwrap_or(&0)
    );
    Ok(())
}

pub struct CoverageRow {
    pub group: String,
    pub count: usize,
    pub share: f64,
}

pub fn coverage_rows(sessions: &BTreeMap<u64, Group>) -> (Vec<CoverageRow>, f64) {
    let total = sessions.len().max(1) as f64;
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut hybrid = 0;
    for g in sessions.values() {
        if let Group::Code(c) = g {
            if group_class(*c) == GroupClass::Hybrid {
                hybrid += 1;
            }
        }
        *by.entry(g.name()).or_default() += 1;
    }
    let mut rows: Vec<CoverageRow> =
        by.into_iter().map(|(group, count)| CoverageRow { group, count, share: 100.0 * count as f64 / total }).collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.group.cmp(&b.group)));
    (rows, 100.0 * hybrid as f64 / total)
}

pub fn coverage(pcap: &Path) -> Result<()> {
    let sessions = parse_pass1(&pass1(pcap)?);
    if sessions.is_empty() {
        println!("No TLS ServerHello found in {}.", pcap.display());
        return Ok(());
    }
    let (rows, pct) = coverage_rows(&sessions);
    println!("{:<32} {:>8} {:>7}", "group", "sessions", "share");
    for r in &rows {
        println!("{:<32} {:>8} {:>6.1}%", r.group, r.count, r.share);
    }
    println!("\n{pct:.0}% of recorded sessions used hybrid key exchange.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn pass1_parsing() {
        // TLS 1.3 key share, TLS 1.2 named curve, HRR then final, hex form, name form.
        let out = "0\t29\t\n1\t\t23\n2\t29,4588\t\n3\t0x11ec\t\n4\tx25519 (29)\t\n5\t\t\n6\t9999\t\nx\t1\t\n";
        let m = parse_pass1(out);
        assert_eq!(m[&0], Group::Code(29));
        assert_eq!(m[&1], Group::Code(23));
        assert_eq!(m[&2], Group::Code(4588));
        assert_eq!(m[&3], Group::Code(4588));
        assert_eq!(m[&4], Group::Code(29));
        assert!(!m.contains_key(&5));
        assert_eq!(m[&6], Group::Code(9999));
        assert_eq!(m.len(), 6);
    }

    #[test]
    fn hrr_across_lines_keeps_last() {
        let m = parse_pass1("7\t23\t\n7\t4588\t\n");
        assert_eq!(m[&7], Group::Code(4588));
    }

    #[test]
    fn pass2_parsing() {
        let out = format!("3\tGET\t/demo\tHost: x\\r\\n{AGG}Authorization: Bearer FAKE-DEMO-TOKEN-1234\\r\\n{AGG}X-Demo-Customer: Asha Demo, asha.demo@example.com\\r\\n\n");
        let m = parse_pass2(&out);
        assert_eq!(m[&3][0], "GET /demo");
        assert_eq!(m[&3][2], "Authorization: Bearer FAKE-DEMO-TOKEN-1234");
        assert_eq!(m[&3][3], "X-Demo-Customer: Asha Demo, asha.demo@example.com");
    }

    #[test]
    fn verdicts() {
        let d = b(&["x25519", "p256"]);
        assert_eq!(verdict(&Group::Code(29), &d), Verdict::Decrypted);
        assert_eq!(verdict(&Group::Code(23), &d), Verdict::Decrypted);
        assert_eq!(verdict(&Group::Code(24), &d), Verdict::ProtectedInterim);
        assert_eq!(verdict(&Group::Code(25), &d), Verdict::ProtectedInterim);
        assert_eq!(verdict(&Group::Code(4588), &d), Verdict::Protected);
        assert_eq!(verdict(&Group::Code(4587), &d), Verdict::Protected);
        assert_eq!(verdict(&Group::Code(4589), &d), Verdict::Protected);
        assert_eq!(verdict(&Group::Code(0x0201), &d), Verdict::Protected);
        assert_eq!(verdict(&Group::Code(30), &d), Verdict::Unknown);
        assert_eq!(verdict(&Group::Raw("weird".into()), &d), Verdict::Unknown);
        let p384 = b(&["x25519", "p256", "p384"]);
        assert_eq!(verdict(&Group::Code(24), &p384), Verdict::Decrypted);
        assert_eq!(verdict(&Group::Code(29), &b(&["p256"])), Verdict::Protected);
    }

    #[test]
    fn hybrids_cannot_be_broken() {
        assert!(check_broken(&b(&["x25519mlkem768"])).is_err());
        assert!(check_broken(&b(&["bogus"])).is_err());
        assert_eq!(check_broken(&b(&["X25519", "P-256"])).unwrap(), b(&["x25519", "p256"]));
    }

    #[test]
    fn coverage_math() {
        let m = parse_pass1("0\t29\t\n1\t4588\t\n");
        let (rows, pct) = coverage_rows(&m);
        assert_eq!(pct, 50.0);
        assert_eq!(rows.len(), 2);
    }
}
