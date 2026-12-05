//! Code and config scan, plus Git history. Owned by WP7.
//!
//! Records rule, file and line only. Never the matched text: a connection
//! string can hold a password.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use ignore::WalkBuilder;
use regex::Regex;

use crate::model::CodeFinding;

pub const RULES: &[(&str, &str)] = &[
    ("pg-sslmode", r"(?i)sslmode=(disable|allow|prefer|require)\b"),
    ("jwt-es256", r"\bES256\b"),
    ("jwt-eddsa", r"\bEdDSA\b"),
    ("curve-p256", r"(?i)prime256v1|secp256r1|nistp256|\bP-256\b"),
    ("curve-25519", r"(?i)\bx25519\b|curve25519|ed25519"),
];

const MAX_FILE: u64 = 1024 * 1024;

pub fn compiled() -> Vec<(&'static str, Regex)> {
    RULES.iter().map(|(n, r)| (*n, Regex::new(r).expect("rule regex"))).collect()
}

/// Line-rule findings for one file's text.
pub fn scan_text(rules: &[(&'static str, Regex)], file: &str, text: &str) -> Vec<CodeFinding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for (name, re) in rules {
            if re.is_match(line) {
                out.push(CodeFinding { rule: name.to_string(), file: file.to_string(), line: i + 1, commit: None });
            }
        }
    }
    out
}

/// WireGuard: every [Peer] section without a PresharedKey line.
pub fn scan_wireguard(file: &str, text: &str) -> Vec<CodeFinding> {
    let mut out = Vec::new();
    let mut peer: Option<usize> = None;
    let mut has_psk = false;
    let close = |peer: Option<usize>, has_psk: bool, out: &mut Vec<CodeFinding>| {
        if let (Some(l), false) = (peer, has_psk) {
            out.push(CodeFinding { rule: "wg-no-psk".into(), file: file.to_string(), line: l, commit: None });
        }
    };
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            close(peer, has_psk, &mut out);
            peer = t.eq_ignore_ascii_case("[peer]").then_some(i + 1);
            has_psk = false;
        } else if peer.is_some() {
            let key = t.split('=').next().unwrap_or("").trim();
            if key.eq_ignore_ascii_case("PresharedKey") {
                has_psk = true;
            }
        }
    }
    close(peer, has_psk, &mut out);
    out
}

fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    std::fs::File::open(path).ok()?.take(MAX_FILE).read_to_end(&mut buf).ok()?;
    if buf[..buf.len().min(8192)].contains(&0) {
        return None; // binary
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub fn scan_repo(repo: &Path, rules: &[(&'static str, Regex)]) -> Result<Vec<CodeFinding>> {
    if !repo.is_dir() {
        bail!("{} is not a directory", repo.display());
    }
    let mut out = Vec::new();
    let walker = WalkBuilder::new(repo)
        .hidden(false) // .env and .github hold config too
        .require_git(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build();
    for entry in walker {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(text) = read_text(path) else { continue };
        let name = path.display().to_string();
        out.extend(scan_text(rules, &name, &text));
        if path.extension().is_some_and(|e| e == "conf") && text.lines().any(|l| l.trim().eq_ignore_ascii_case("[peer]")) {
            out.extend(scan_wireguard(&name, &text));
        }
    }
    Ok(out)
}

pub const HISTORY_NEEDLES: &[&str] = &["recipient: age1", "-----BEGIN AGE ENCRYPTED FILE-----"];

pub fn scan_history(repo: &Path) -> Result<Vec<CodeFinding>> {
    let mut commits: Vec<String> = Vec::new();
    for needle in HISTORY_NEEDLES {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["log", "--all", &format!("-S{needle}"), "--format=%H"])
            .output()
            .context("run git (is it installed?)")?;
        if !out.status.success() {
            bail!("git log in {}: {}", repo.display(), String::from_utf8_lossy(&out.stderr).trim());
        }
        for h in String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|h| !h.is_empty()) {
            if !commits.iter().any(|c| c == h) {
                commits.push(h.to_string());
            }
        }
    }
    Ok(commits
        .into_iter()
        .map(|c| CodeFinding { rule: "age-in-history".into(), file: repo.display().to_string(), line: 0, commit: Some(c) })
        .collect())
}

pub fn scan(repos: &[PathBuf], history: bool) -> Result<Vec<CodeFinding>> {
    let rules = compiled();
    let mut out = Vec::new();
    for repo in repos {
        out.extend(scan_repo(repo, &rules)?);
        if history {
            match scan_history(repo) {
                Ok(f) => out.extend(f),
                Err(e) => eprintln!("warning: history scan skipped: {e:#}"),
            }
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.rule.cmp(&b.rule)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_hit(line: &str) -> Vec<String> {
        scan_text(&compiled(), "f", line).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn each_rule() {
        assert_eq!(rules_hit("DATABASE_URL=postgres://u:hunter2@db/x?sslmode=require"), vec!["pg-sslmode"]);
        assert!(rules_hit("sslmode=verify-full").is_empty());
        assert_eq!(rules_hit(r#"alg: "ES256""#), vec!["jwt-es256"]);
        assert!(rules_hit("ES2560").is_empty());
        assert_eq!(rules_hit("algorithm = EdDSA"), vec!["jwt-eddsa"]);
        assert_eq!(rules_hit("ssl_ecdh_curve prime256v1;"), vec!["curve-p256"]);
        assert_eq!(rules_hit("curve: P-256"), vec!["curve-p256"]);
        assert_eq!(rules_hit("ssh-ed25519 AAAA"), vec!["curve-25519"]);
        assert_eq!(rules_hit("groups = x25519"), vec!["curve-25519"]);
    }

    #[test]
    fn hybrid_name_is_not_flagged() {
        assert!(rules_hit("ssl_ecdh_curve X25519MLKEM768:secp384r1;").is_empty());
    }

    #[test]
    fn findings_never_hold_text() {
        let f = scan_text(&compiled(), "app.env", "a\nURL=postgres://u:s3cret@h/db?sslmode=disable\n");
        assert_eq!(f, vec![CodeFinding { rule: "pg-sslmode".into(), file: "app.env".into(), line: 2, commit: None }]);
        assert!(!serde_json::to_string(&f).unwrap().contains("s3cret"));
    }

    #[test]
    fn wireguard() {
        let conf = "[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = a\nPresharedKey = b\n\n[Peer]\nPublicKey = c\nAllowedIPs = 0.0.0.0/0\n";
        let f = scan_wireguard("wg0.conf", conf);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, 8);
        assert!(scan_wireguard("x.conf", "[Interface]\nPrivateKey = x\n").is_empty());
    }
}
