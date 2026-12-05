//! Key-only kinds: jwks, dnssec, dkim. Owned by WP4.
//!
//! These have no key exchange to probe, so only keys and key_grade are filled.

use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;

use crate::keys::{self, Graded};
use crate::model::{Kind, ScanRecord};
use crate::target::{Target, parse_url};
use crate::tls;

fn with_keys(mut rec: ScanRecord, graded: Vec<Graded>) -> ScanRecord {
    rec.reachable = true;
    rec.key_grade = keys::worst(graded.iter().map(|(_, g)| g));
    rec.keys = graded.into_iter().map(|(l, _)| l).collect();
    rec.finish()
}

fn failed(mut rec: ScanRecord, reachable: bool, e: anyhow::Error) -> ScanRecord {
    rec.reachable = reachable;
    rec.error = Some(format!("{e:#}"));
    rec.finish()
}

// ---------- jwks ----------

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    crv: Option<String>,
    alg: Option<String>,
    kid: Option<String>,
    n: Option<String>,
}

/// Grade every key in a JWKS document.
pub fn grade_jwks(body: &[u8]) -> Result<Vec<Graded>> {
    let set: Jwks = serde_json::from_slice(body).context("parse JWKS")?;
    Ok(set
        .keys
        .iter()
        .map(|k| {
            let bits = k.n.as_deref().and_then(|n| URL_SAFE_NO_PAD.decode(n.trim_end_matches('=')).ok()).map(|n| {
                let lead = n.iter().take_while(|&&b| b == 0).count();
                (n.len() - lead) * 8 - n.get(lead).map_or(0, |b| b.leading_zeros() as usize)
            });
            let (label, g) = keys::grade_jwk(&k.kty, k.crv.as_deref(), k.alg.as_deref(), bits);
            let label = match &k.kid {
                Some(kid) => format!("{label} kid={}", kid.chars().take(40).collect::<String>()),
                None => label,
            };
            (label, g)
        })
        .collect())
}

pub fn scan_jwks(target: &Target, timeout: Duration) -> ScanRecord {
    let rec = ScanRecord::new(target.display(), Kind::Jwks, target.tag.clone());
    let fetch = || -> Result<Vec<u8>> {
        let url = parse_url(target.url.as_deref().ok_or_else(|| anyhow!("jwks target has no URL"))?)?;
        let cfg = tls::probe_config(tls::default_groups(), tls::TLS13_AND_12)?;
        let resp = tls::https_get(&url, &[("Accept", "application/json")], cfg, timeout)?;
        if !resp.status_line.split_whitespace().nth(1).is_some_and(|c| c.starts_with('2')) {
            bail!("JWKS fetch returned {}", resp.status_line);
        }
        Ok(resp.body)
    };
    match fetch() {
        Ok(body) => match grade_jwks(&body) {
            Ok(g) if g.is_empty() => failed(rec, true, anyhow!("JWKS has no keys")),
            Ok(g) => with_keys(rec, g),
            Err(e) => failed(rec, true, e),
        },
        Err(e) => {
            let reachable = !format!("{e:#}").starts_with("connect") && !format!("{e:#}").starts_with("resolve");
            failed(rec, reachable, e)
        }
    }
}

// ---------- dig ----------

fn dig(args: &[&str], timeout: Duration) -> Result<String> {
    let secs = timeout.as_secs().max(1).to_string();
    let out = Command::new("dig")
        .arg(format!("+time={secs}"))
        .arg("+tries=1")
        .args(args)
        .output()
        .context("run dig (is it installed?)")?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        bail!("dig failed: {}{}", String::from_utf8_lossy(&out.stderr).trim(), stdout.trim());
    }
    // dig +short prints ";; ..." comments on timeouts.
    if stdout.lines().any(|l| l.starts_with(";;")) {
        bail!("dig: {}", stdout.lines().find(|l| l.starts_with(";;")).unwrap_or_default().trim_start_matches(";; "));
    }
    Ok(stdout)
}

// ---------- dnssec ----------

/// Algorithms from `dig +short DNSKEY` lines: flags protocol algorithm key.
pub fn dnskey_algorithms(out: &str) -> Vec<u8> {
    let mut algs: Vec<u8> = out
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_flags, proto, alg) = (f.next()?, f.next()?, f.next()?);
            if proto != "3" {
                return None;
            }
            alg.parse().ok()
        })
        .collect();
    algs.sort_unstable();
    algs.dedup();
    algs
}

pub fn scan_dnssec(target: &Target, timeout: Duration) -> ScanRecord {
    let rec = ScanRecord::new(target.display(), Kind::Dnssec, target.tag.clone());
    match dig(&["+short", "DNSKEY", &target.host], timeout) {
        Ok(out) => {
            let algs = dnskey_algorithms(&out);
            if algs.is_empty() {
                return failed(rec, true, anyhow!("unsigned zone"));
            }
            with_keys(rec, algs.into_iter().map(keys::grade_dnssec_alg).collect())
        }
        Err(e) => failed(rec, false, e),
    }
}

// ---------- dkim ----------

/// Join the quoted strings of one TXT record.
pub fn join_txt(line: &str) -> String {
    let mut out = String::new();
    let mut in_q = false;
    let mut esc = false;
    for c in line.chars() {
        match (in_q, esc, c) {
            (true, true, _) => {
                out.push(c);
                esc = false;
            }
            (true, false, '\\') => esc = true,
            (_, false, '"') => in_q = !in_q,
            (true, false, _) => out.push(c),
            _ => {}
        }
    }
    if out.is_empty() && !line.contains('"') { line.trim().to_string() } else { out }
}

/// (k, p) from a DKIM record. k defaults to rsa.
pub fn dkim_tags(record: &str) -> (String, Option<String>) {
    let mut k = "rsa".to_string();
    let mut p = None;
    for tag in record.split(';') {
        if let Some((name, val)) = tag.split_once('=') {
            let val: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            match name.trim() {
                "k" => k = val,
                "p" => p = Some(val),
                _ => {}
            }
        }
    }
    (k, p)
}

pub fn grade_dkim_record(record: &str) -> Result<Graded> {
    let (k, p) = dkim_tags(record);
    let p = p.ok_or_else(|| anyhow!("DKIM record has no p= tag"))?;
    if p.is_empty() {
        bail!("DKIM key revoked (empty p=)");
    }
    let der = STANDARD.decode(&p).context("DKIM p= is not base64")?;
    keys::grade_dkim(&k, &der)
}

pub fn scan_dkim(target: &Target, timeout: Duration) -> ScanRecord {
    let rec = ScanRecord::new(target.display(), Kind::Dkim, target.tag.clone());
    let out = match dig(&["+short", "TXT", &target.host], timeout) {
        Ok(o) => o,
        Err(e) => return failed(rec, false, e),
    };
    let records: Vec<String> = out.lines().map(join_txt).filter(|r| r.contains("p=")).collect();
    if records.is_empty() {
        return failed(rec, true, anyhow!("no DKIM record"));
    }
    let mut graded = Vec::new();
    let mut errors = Vec::new();
    for r in &records {
        match grade_dkim_record(r) {
            Ok(g) => graded.push(g),
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    let mut rec = with_keys(rec, graded);
    if !errors.is_empty() {
        rec.error = Some(errors.join("; "));
    }
    rec
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Grade;

    #[test]
    fn jwks_grading() {
        // RFC 7517 A.1 example keys: one P-256, one RSA 2048.
        let body = br#"{"keys":[
          {"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"},
          {"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}
        ]}"#;
        let g = grade_jwks(body).unwrap();
        assert_eq!(g[0], ("ECDSA P-256 kid=1".into(), Grade::Weak));
        assert_eq!(g[1], ("RSA 2048 (RS256) kid=2011-04-29".into(), Grade::Interim));
        assert!(grade_jwks(b"{}").is_err());
    }

    #[test]
    fn dnskey_lines() {
        let out = "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0d xbjjh== \n256 3 13 oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWz\n256 3 8 AwEAAa...\n";
        assert_eq!(dnskey_algorithms(out), vec![8, 13]);
        assert!(dnskey_algorithms("").is_empty());
    }

    #[test]
    fn dkim_records() {
        let line = r#""v=DKIM1; k=rsa; " "p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA""#;
        assert_eq!(join_txt(line), "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA");
        let (k, p) = dkim_tags("v=DKIM1; p=abc");
        assert_eq!((k.as_str(), p.as_deref()), ("rsa", Some("abc")));

        let spki: String = include_str!("../tests/data/rsa2048.spki.b64").split_whitespace().collect();
        let rec = format!("v=DKIM1; k=rsa; p={spki}");
        assert_eq!(grade_dkim_record(&rec).unwrap(), ("DKIM RSA 2048".into(), Grade::Interim));
        assert_eq!(grade_dkim_record("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=").unwrap().1, Grade::Weak);
        let e = grade_dkim_record("v=DKIM1; p=").unwrap_err();
        assert!(format!("{e}").contains("revoked"));
    }
}
