//! Harvest-now ledger: bytes already sent over classical key exchange. Owned by WP6.
//!
//! Needs an access log that records the negotiated group, for example nginx
//! with $ssl_curve in its log_format.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::model::{GroupClass, group_class, group_name, parse_group};

#[derive(Debug, Default, PartialEq)]
pub struct Ledger {
    /// Bytes per group name.
    pub per_group: BTreeMap<String, u64>,
    pub classical: u64,
    pub interim: u64,
    pub hybrid: u64,
    pub other: u64,
    pub lines: usize,
    pub skipped: usize,
}

impl Ledger {
    pub fn total(&self) -> u64 {
        self.classical + self.interim + self.hybrid + self.other
    }

    /// Share of bytes that crossed classical key exchange (X25519, P-256, P-384, P-521).
    pub fn classical_share(&self) -> f64 {
        let t = self.total();
        if t == 0 { 0.0 } else { 100.0 * (self.classical + self.interim) as f64 / t as f64 }
    }
}

/// Fields are 1-based, split on whitespace. Quoted nginx fields count as their words.
pub fn tally<R: BufRead>(r: R, group_field: usize, bytes_field: usize) -> Result<Ledger> {
    if group_field == 0 || bytes_field == 0 {
        bail!("--group-field and --bytes-field are 1-based column numbers");
    }
    let mut l = Ledger::default();
    for line in r.lines() {
        let line = line.context("read access log")?;
        if line.trim().is_empty() {
            continue;
        }
        l.lines += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(g), Some(b)) = (cols.get(group_field - 1), cols.get(bytes_field - 1)) else {
            l.skipped += 1;
            continue;
        };
        let g = g.trim_matches('"');
        let Ok(bytes) = b.trim_matches('"').parse::<u64>() else {
            l.skipped += 1;
            continue;
        };
        let (name, class) = match parse_group(g) {
            Some(c) => (group_name(c), group_class(c)),
            None if g == "-" || g.is_empty() => ("no TLS".to_string(), GroupClass::Unknown),
            None => (g.to_string(), GroupClass::Unknown),
        };
        *l.per_group.entry(name).or_default() += bytes;
        match class {
            GroupClass::Classical => l.classical += bytes,
            GroupClass::Interim => l.interim += bytes,
            GroupClass::Hybrid => l.hybrid += bytes,
            GroupClass::Unknown => l.other += bytes,
        }
    }
    Ok(l)
}

pub fn gb(bytes: u64) -> String {
    format!("{:.2}", bytes as f64 / 1e9)
}

pub fn run(path: &Path, group_field: usize, bytes_field: usize) -> Result<()> {
    let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let l = tally(BufReader::new(f), group_field, bytes_field)?;
    println!("{:<24} {:>16}", "group", "bytes");
    let mut rows: Vec<_> = l.per_group.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1));
    for (g, b) in rows {
        println!("{g:<24} {b:>16}");
    }
    println!();
    println!("classical bytes: {} ({} GB)", l.classical + l.interim, gb(l.classical + l.interim));
    println!("hybrid bytes:    {} ({} GB)", l.hybrid, gb(l.hybrid));
    if l.other > 0 {
        println!("other bytes:     {} ({} GB, group not recognised or no TLS)", l.other, gb(l.other));
    }
    println!("classical share: {:.1}%", l.classical_share());
    if l.skipped > 0 {
        eprintln!("skipped {} of {} lines without both fields", l.skipped, l.lines);
    }
    println!("\n{} GB crossed classical key exchange in this log.", gb(l.classical + l.interim));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_per_group() {
        let log = "\
1.2.3.4 GET /a 200 1000 X25519MLKEM768
1.2.3.4 GET /b 200 2000 x25519
1.2.3.4 GET /c 200 3000 prime256v1
1.2.3.4 GET /d 200 500 0x11ec
1.2.3.4 GET /e 200 100 secp384r1
1.2.3.4 GET /f 200 7 -
short line
1.2.3.4 GET /g 200 notanumber x25519
";
        let l = tally(log.as_bytes(), 6, 5).unwrap();
        assert_eq!(l.hybrid, 1500);
        assert_eq!(l.classical, 5000);
        assert_eq!(l.interim, 100);
        assert_eq!(l.other, 7);
        assert_eq!(l.per_group["X25519MLKEM768"], 1500);
        assert_eq!(l.skipped, 2);
        assert!((l.classical_share() - 100.0 * 5100.0 / 6607.0).abs() < 1e-9);
        assert!(tally("".as_bytes(), 0, 1).is_err());
        assert_eq!(gb(2_500_000_000), "2.50");
    }

    #[test]
    fn pure_mlkem_is_not_classical() {
        // nginx's $ssl_curve prints OpenSSL's name for a pure ML-KEM group.
        let l = tally("1.2.3.4 GET /a 200 400 MLKEM768\n".as_bytes(), 6, 5).unwrap();
        assert_eq!((l.hybrid, l.other), (400, 0));
        assert_eq!(l.per_group["MLKEM768"], 400);
    }
}
