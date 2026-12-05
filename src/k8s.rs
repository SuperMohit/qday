//! Kubernetes TLS secrets. Owned by WP4.
//!
//! Reads the current kubectl context, read-only. Never prints, logs or stores
//! tls.key: the deserializer below only knows the tls.crt field.

use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

use crate::keys;
use crate::model::{Kind, ScanRecord};

#[derive(Deserialize)]
struct SecretList {
    items: Vec<Secret>,
}

#[derive(Deserialize)]
struct Secret {
    metadata: Meta,
    #[serde(default)]
    data: Option<Data>,
}

#[derive(Deserialize)]
struct Meta {
    name: String,
    namespace: Option<String>,
}

/// Only tls.crt. tls.key is skipped by serde and never held.
#[derive(Deserialize)]
struct Data {
    #[serde(rename = "tls.crt")]
    crt: Option<String>,
}

pub fn records_from_json(json: &[u8]) -> Result<Vec<ScanRecord>> {
    let list: SecretList = serde_json::from_slice(json).context("parse kubectl output")?;
    let mut out = Vec::new();
    for s in list.items {
        let ns = s.metadata.namespace.unwrap_or_else(|| "default".into());
        let mut rec = ScanRecord::new(format!("k8s:{ns}/{}", s.metadata.name), Kind::K8sSecret, Some(ns));
        rec.reachable = true;
        let crt = s.data.and_then(|d| d.crt).filter(|c| !c.is_empty());
        let graded = crt
            .context("secret has no tls.crt")
            .and_then(|c| STANDARD.decode(c.trim()).context("tls.crt is not base64"))
            .and_then(|pem| keys::grade_cert_pem(&pem));
        match graded {
            Ok((label, grade)) => {
                rec.keys.push(label);
                rec.key_grade = Some(grade);
            }
            Err(e) => rec.error = Some(format!("{e:#}")),
        }
        out.push(rec.finish());
    }
    Ok(out)
}

pub fn scan(timeout: Duration) -> Result<Vec<ScanRecord>> {
    let out = Command::new("kubectl")
        .args(["get", "secrets", "-A", "--field-selector", "type=kubernetes.io/tls", "-o", "json"])
        .arg(format!("--request-timeout={}s", timeout.as_secs().max(1)))
        .output()
        .context("run kubectl (is it installed?)")?;
    if !out.status.success() {
        bail!("kubectl failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    records_from_json(&out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Status;

    #[test]
    fn parses_secrets_without_keeping_keys() {
        let crt = STANDARD.encode(include_str!("../tests/data/p256.crt"));
        let json = format!(
            r#"{{"items":[
              {{"metadata":{{"name":"web-tls","namespace":"prod"}},"data":{{"tls.crt":"{crt}","tls.key":"U0VDUkVU"}}}},
              {{"metadata":{{"name":"empty","namespace":"dev"}},"data":{{"tls.crt":"","tls.key":""}}}}
            ]}}"#
        );
        let recs = records_from_json(json.as_bytes()).unwrap();
        assert_eq!(recs[0].target, "k8s:prod/web-tls");
        assert_eq!(recs[0].keys, vec!["ECDSA P-256".to_string()]);
        assert_eq!(recs[0].status, Status::Red);
        assert_eq!(recs[1].status, Status::Unknown);
        let out = serde_json::to_string(&recs).unwrap();
        assert!(!out.contains("U0VDUkVU") && !out.contains("SECRET"));
    }
}
