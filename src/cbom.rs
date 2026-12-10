//! CycloneDX 1.6 CBOM export. Owned by WP5.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::model::{CodeFinding, Kind, ScanRecord};
use crate::report::Inputs;

/// UTC timestamp, RFC 3339, without a date crate.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// A version-4-shaped UUID from the clock and content; no uuid crate needed.
fn serial(seed: &str, now: u128) -> String {
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for b in seed.bytes().chain(now.to_le_bytes()) {
        h ^= b as u128;
        h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    let x = (h & !(0xf << 76) | (0x4 << 76)) & !(0x3 << 62) | (0x2 << 62);
    let s = format!("{x:032x}");
    format!("urn:uuid:{}-{}-{}-{}-{}", &s[0..8], &s[8..12], &s[12..16], &s[16..20], &s[20..32])
}

fn protocol_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Ssh => "ssh",
        _ => "tls",
    }
}

fn record_component(i: usize, r: &ScanRecord) -> Value {
    let props = |r: &ScanRecord| -> Vec<Value> {
        let mut p = vec![json!({"name": "qday:status", "value": r.status.as_str()}), json!({"name": "qday:fix", "value": r.fix})];
        if let Some(t) = &r.tag {
            p.push(json!({"name": "qday:tag", "value": t}));
        }
        if let Some(g) = r.key_grade {
            p.push(json!({"name": "qday:key_grade", "value": g.as_str()}));
        }
        if let Some(e) = &r.error {
            p.push(json!({"name": "qday:error", "value": e}));
        }
        for (name, v) in [
            ("qday:tls12", r.tls12),
            ("qday:default_retry", r.default_retry),
            ("qday:retries_to_hybrid", r.retries_to_hybrid),
        ] {
            if let Some(v) = v {
                p.push(json!({"name": name, "value": v.to_string()}));
            }
        }
        p
    };
    let bom_ref = format!("qday-target-{i}");
    let mut groups: Vec<String> = Vec::new();
    let crypto = if r.kind.has_kx() {
        if r.hybrid == Some(true) {
            if !r.hybrid_groups.is_empty() {
                groups.extend(r.hybrid_groups.iter().cloned());
            } else if r.kind.tls_based() {
                // A scan file from before hybrid_groups: its probe offered X25519MLKEM768 alone.
                groups.push("X25519MLKEM768".into());
            } else {
                groups.push("unnamed hybrid (rescan to name it)".into());
            }
        }
        if r.x25519_open == Some(true) {
            groups.push("X25519".into());
        }
        if r.p256_open == Some(true) {
            groups.push("P-256".into());
        }
        let mut pp = json!({"type": protocol_type(r.kind)});
        if r.kind.tls_based() {
            pp["version"] = json!(if r.tls13 == Some(true) { "1.3" } else { "1.2" });
        }
        json!({"assetType": "protocol", "protocolProperties": pp})
    } else if matches!(r.kind, Kind::K8sSecret) {
        json!({
            "assetType": "certificate",
            "certificateProperties": {"certificateFormat": "X.509"}
        })
    } else {
        json!({
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "public-key"}
        })
    };
    let mut props = props(r);
    for g in &groups {
        props.push(json!({"name": "qday:offered_group", "value": g}));
    }
    for k in &r.keys {
        props.push(json!({"name": "qday:key", "value": k}));
    }
    if let Some(g) = &r.default_group {
        props.push(json!({"name": "qday:default_group", "value": g}));
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": r.target,
        "description": format!("{} target scanned by qday", r.kind.as_str()),
        "cryptoProperties": crypto,
        "properties": props,
    })
}

fn finding_primitive(rule: &str) -> &'static str {
    match rule {
        "jwt-es256" | "jwt-eddsa" => "signature",
        "curve-p256" | "curve-25519" | "wg-no-psk" => "key-agree",
        "age-in-history" => "pke",
        _ => "other",
    }
}

fn finding_components(findings: &[CodeFinding]) -> Vec<Value> {
    // One component per rule, with every occurrence as evidence.
    let mut rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    rules
        .into_iter()
        .map(|rule| {
            let occ: Vec<Value> = findings
                .iter()
                .filter(|f| f.rule == rule)
                .map(|f| {
                    let mut o = json!({"location": f.file});
                    if f.line > 0 {
                        o["line"] = json!(f.line);
                    }
                    if let Some(c) = &f.commit {
                        o["additionalContext"] = json!(format!("commit {c}"));
                    }
                    o
                })
                .collect();
            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("qday-code-{rule}"),
                "name": rule,
                "description": "Code or config finding from qday code",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": finding_primitive(rule)}
                },
                "evidence": {"occurrences": occ}
            })
        })
        .collect()
}

pub fn build(inputs: &Inputs) -> Value {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let seed: String = inputs.records.iter().map(|r| r.target.as_str()).collect();
    let mut components: Vec<Value> = inputs.records.iter().enumerate().map(|(i, r)| record_component(i, r)).collect();
    components.extend(finding_components(&inputs.findings));
    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial(&seed, now.as_nanos()),
        "version": 1,
        "metadata": {
            "timestamp": rfc3339(now.as_secs()),
            "tools": {"components": [{"type": "application", "name": "qday", "version": env!("CARGO_PKG_VERSION")}]}
        },
        "components": components
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Grade;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_796_428_800), "2026-12-05T00:00:00Z");
        assert_eq!(rfc3339(951_782_400 + 3661), "2000-02-29T01:01:01Z");
    }

    #[test]
    fn serial_shape() {
        let s = serial("x", 1);
        let re = regex::Regex::new(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").unwrap();
        assert!(re.is_match(&s), "{s}");
    }

    fn offered(c: &serde_json::Value) -> Vec<String> {
        c["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["name"] == "qday:offered_group")
            .map(|p| p["value"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn offered_groups_name_the_real_pq_group() {
        let kx = |kind: Kind, groups: &[&str]| {
            let mut r = ScanRecord::new("t", kind, None);
            r.reachable = true;
            r.hybrid = Some(true);
            r.x25519_open = Some(true);
            r.hybrid_groups = groups.iter().map(|g| g.to_string()).collect();
            r.finish()
        };
        let records = vec![
            kx(Kind::Tls, &["MLKEM768"]),
            kx(Kind::Tls, &[]),
            kx(Kind::Ssh, &["sntrup761x25519-sha512@openssh.com"]),
            kx(Kind::Ssh, &[]),
        ];
        let doc = build(&Inputs { records, findings: vec![] });
        let c = doc["components"].as_array().unwrap();
        assert_eq!(offered(&c[0]), ["MLKEM768", "X25519"]);
        assert_eq!(offered(&c[1]), ["X25519MLKEM768", "X25519"], "old scan file: the probe offered X25519MLKEM768 alone");
        assert_eq!(offered(&c[2]), ["sntrup761x25519-sha512@openssh.com", "X25519"], "no ML-KEM claimed for sntrup");
        assert_eq!(offered(&c[3])[0], "unnamed hybrid (rescan to name it)");
    }

    #[test]
    fn components() {
        let mut t = ScanRecord::new("a:443", Kind::Tls, None);
        t.reachable = true;
        t.hybrid = Some(false);
        t.tls13 = Some(true);
        let mut k = ScanRecord::new("k8s:ns/x", Kind::K8sSecret, None);
        k.key_grade = Some(Grade::Weak);
        let j = ScanRecord::new("jwks:https://x/", Kind::Jwks, None);
        let f = CodeFinding { rule: "jwt-es256".into(), file: "a.rs".into(), line: 4, commit: None };
        let doc = build(&Inputs { records: vec![t.finish(), k.finish(), j.finish()], findings: vec![f] });
        let c = doc["components"].as_array().unwrap();
        assert_eq!(c[0]["cryptoProperties"]["assetType"], "protocol");
        assert_eq!(c[0]["cryptoProperties"]["protocolProperties"]["version"], "1.3");
        assert_eq!(c[1]["cryptoProperties"]["assetType"], "certificate");
        assert_eq!(c[2]["cryptoProperties"]["assetType"], "related-crypto-material");
        assert_eq!(c[3]["evidence"]["occurrences"][0]["line"], 4);
        assert_eq!(doc["specVersion"], "1.6");
    }
}
