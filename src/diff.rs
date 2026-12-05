//! Burn-down between two scan files. Owned by WP5.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};

use crate::model::{Kind, ScanRecord, Status};

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    pub new_red: Vec<String>,
    pub fixed: Vec<String>,
    pub still_red: Vec<String>,
    pub red_before: usize,
    pub red_after: usize,
}

pub fn compare(old: &[ScanRecord], new: &[ScanRecord]) -> Diff {
    let key = |r: &ScanRecord| (r.target.clone(), r.kind);
    let old_by: HashMap<(String, Kind), Status> = old.iter().map(|r| (key(r), r.status)).collect();
    let mut d = Diff {
        red_before: old.iter().filter(|r| r.status == Status::Red).count(),
        red_after: new.iter().filter(|r| r.status == Status::Red).count(),
        ..Default::default()
    };
    for r in new {
        let was = old_by.get(&key(r)).copied();
        match (was, r.status) {
            (Some(Status::Red), Status::Red) => d.still_red.push(r.target.clone()),
            (_, Status::Red) => d.new_red.push(r.target.clone()),
            (Some(Status::Red), Status::Amber | Status::Green) => d.fixed.push(r.target.clone()),
            _ => {}
        }
    }
    d
}

fn load(p: &Path) -> Result<Vec<ScanRecord>> {
    let text = std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a list of scan records", p.display()))
}

pub fn run(old: &Path, new: &Path) -> Result<Diff> {
    let old_recs = load(old)?;
    let new_recs = load(new)?;
    let d = compare(&old_recs, &new_recs);
    let list = |title: &str, items: &[String]| {
        println!("{title} ({}):", items.len());
        for i in items {
            println!("  {i}");
        }
        if items.is_empty() {
            println!("  none");
        }
    };
    list("New reds", &d.new_red);
    list("Fixed", &d.fixed);
    list("Still red", &d.still_red);
    let removed: Vec<_> = old_recs
        .iter()
        .filter(|o| o.status == Status::Red && !new_recs.iter().any(|n| n.target == o.target && n.kind == o.kind))
        .map(|o| o.target.clone())
        .collect();
    if !removed.is_empty() {
        list("Red, no longer in the list", &removed);
    }
    println!(
        "Red: {} \u{2192} {} ({} fixed, {} new).",
        d.red_before,
        d.red_after,
        d.fixed.len(),
        d.new_red.len()
    );
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(t: &str, s: Status) -> ScanRecord {
        let mut r = ScanRecord::new(t, Kind::Tls, None);
        r.status = s;
        r
    }

    #[test]
    fn lists() {
        let old = vec![rec("a", Status::Red), rec("b", Status::Red), rec("c", Status::Green), rec("gone", Status::Red)];
        let new = vec![rec("a", Status::Red), rec("b", Status::Amber), rec("c", Status::Red), rec("d", Status::Red), rec("e", Status::Green)];
        let d = compare(&old, &new);
        assert_eq!(d.still_red, vec!["a"]);
        assert_eq!(d.fixed, vec!["b"]);
        assert_eq!(d.new_red, vec!["c", "d"]);
        assert_eq!((d.red_before, d.red_after), (3, 3));
    }

    #[test]
    fn same_target_other_kind_is_distinct() {
        let mut o = rec("x", Status::Red);
        o.kind = Kind::Smtp;
        let d = compare(&[o], &[rec("x", Status::Red)]);
        assert_eq!(d.new_red, vec!["x"]);
    }

    #[test]
    fn unknown_is_not_fixed() {
        let d = compare(&[rec("a", Status::Red)], &[rec("a", Status::Unknown)]);
        assert!(d.fixed.is_empty() && d.new_red.is_empty() && d.still_red.is_empty());
    }
}
