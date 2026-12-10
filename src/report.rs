//! The dashboard: one static HTML file, no scripts, all CSS inline. Owned by WP5.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::model::{self, CodeFinding, ScanRecord, Status};

#[derive(Default, Debug)]
pub struct Inputs {
    pub records: Vec<ScanRecord>,
    pub findings: Vec<CodeFinding>,
}

/// Read every input file. Arrays of objects with "target" are scan records;
/// arrays with "rule" are code findings; anything else (a CBOM, say) is skipped.
pub fn load_inputs(paths: &[PathBuf]) -> Result<Inputs> {
    let mut inputs = Inputs::default();
    for p in paths {
        let text = std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
        let v: serde_json::Value = serde_json::from_str(&text).with_context(|| format!("parse {}", p.display()))?;
        let Some(arr) = v.as_array() else {
            eprintln!("skipping {}: not a qday scan or code file", p.display());
            continue;
        };
        let Some(first) = arr.first() else { continue };
        if first.get("target").is_some() {
            let recs: Vec<ScanRecord> =
                serde_json::from_value(v).with_context(|| format!("{} is not a list of scan records", p.display()))?;
            inputs.records.extend(recs);
        } else if first.get("rule").is_some() {
            let f: Vec<CodeFinding> =
                serde_json::from_value(v).with_context(|| format!("{} is not a list of code findings", p.display()))?;
            inputs.findings.extend(f);
        } else {
            eprintln!("skipping {}: not a qday scan or code file", p.display());
        }
    }
    Ok(inputs)
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn yn(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "\u{2013}",
    }
}

/// The Hybrid cell: yes/no, with the post-quantum groups when the scan named them.
fn hybrid_cell(r: &ScanRecord) -> String {
    match (r.hybrid, r.hybrid_groups.is_empty()) {
        (Some(true), _) if model::selects_classical(r) => format!(
            "supported, not chosen<div class=\"keys\">{}</div>",
            esc(&r.hybrid_groups.join(", "))
        ),
        (Some(true), false) => {
            let note = if r.retries_to_hybrid == Some(false) {
                "<div class=\"keys\">takes an X25519 key share without asking for the hybrid one</div>"
            } else {
                ""
            };
            format!("yes<div class=\"keys\">{}</div>{note}", esc(&r.hybrid_groups.join(", ")))
        }
        _ => yn(r.hybrid).to_string(),
    }
}

/// The browser-like client's group, and whether the server asked it to retry first.
fn default_cell(r: &ScanRecord) -> String {
    let g = esc(r.default_group.as_deref().unwrap_or("\u{2013}"));
    if r.default_retry == Some(true) { format!("{g}<div class=\"keys\">after HelloRetryRequest</div>") } else { g }
}

/// Cell class for a yes/no where `good` is the safe answer.
fn yn_class(v: Option<bool>, good: bool) -> &'static str {
    match v {
        Some(x) if x == good => "ok",
        Some(_) => "bad",
        None => "na",
    }
}

const CSS: &str = r#"
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1b;--mute:#6b6b66;--line:#e4e3de;
--red:#c62828;--red-bg:#fdecea;--amber:#a15c00;--amber-bg:#fff3e0;--green:#2e7d32;--green-bg:#e8f5e9;--unk:#555;--unk-bg:#eeeeec}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--card:#1f1f1e;--ink:#ecebe6;--mute:#9a9992;--line:#33332f;
--red:#ff8a80;--red-bg:#3a1d1b;--amber:#ffb74d;--amber-bg:#3a2a14;--green:#81c784;--green-bg:#1b2e1c;--unk:#bbb;--unk-bg:#2a2a28}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1480px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:15px;font-weight:600;margin:0 0 24px;color:var(--mute);letter-spacing:.02em}
h2{font-size:17px;margin:40px 0 12px}
.hero{display:flex;gap:32px;align-items:flex-end;flex-wrap:wrap;margin-bottom:24px}
.cov{font-size:96px;font-weight:700;line-height:1;letter-spacing:-.03em;font-variant-numeric:tabular-nums}
.cov small{font-size:40px}
.covlabel{color:var(--mute);max-width:320px;padding-bottom:10px}
.bar{height:10px;border-radius:5px;background:var(--line);overflow:hidden;margin:8px 0 28px;max-width:640px}
.bar span{display:block;height:100%;background:var(--green)}
.groups{display:flex;gap:16px;flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;min-width:180px}
.card h3{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute)}
.card table{border-collapse:collapse;width:100%}
.card td{padding:2px 0}.card td.n{text-align:right;font-variant-numeric:tabular-nums;font-weight:600;padding-left:16px}
.banner{background:var(--red-bg);color:var(--red);border:1px solid var(--red);border-radius:10px;padding:14px 18px;margin:24px 0}
.banner strong{display:block;margin-bottom:4px}
.banner code{font-size:13px}
.tablewrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table.rows{border-collapse:collapse;width:100%;font-size:13px}
.rows th{text-align:left;font-weight:600;color:var(--mute);font-size:11px;text-transform:uppercase;letter-spacing:.05em;padding:10px 10px;border-bottom:1px solid var(--line);white-space:nowrap;position:sticky;top:0;background:var(--card)}
.rows td{padding:8px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.rows tr:last-child td{border-bottom:0}
.rows td.t{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all;min-width:180px}
.rows td.fix{min-width:230px;color:var(--ink)}
.rows td.keys{min-width:170px;max-width:230px;font-size:12px;overflow-wrap:anywhere}
.rows td.t{max-width:220px}
.rows td.err{color:var(--mute);font-size:12px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-weight:600;font-size:12px}
.s-red{background:var(--red-bg);color:var(--red)}.s-amber{background:var(--amber-bg);color:var(--amber)}
.s-green{background:var(--green-bg);color:var(--green)}.s-unknown{background:var(--unk-bg);color:var(--unk)}
.ok{color:var(--green)}.bad{color:var(--red);font-weight:600}.na{color:var(--mute)}
.mute{color:var(--mute)}
footer{margin-top:40px;color:var(--mute);font-size:12px}
"#;

pub fn render(inputs: &Inputs) -> String {
    let recs = &inputs.records;
    let mut h = String::new();
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>qday: post-quantum readiness</title><style>{CSS}</style></head><body><main>\n"
    );
    h.push_str("<h1>qday \u{00b7} post-quantum readiness</h1>\n");

    // Coverage number.
    let kx_reach = recs.iter().filter(|r| r.kind.has_kx() && r.reachable).count();
    let kx_hybrid = recs.iter().filter(|r| r.kind.has_kx() && r.reachable && model::negotiates_hybrid(r)).count();
    match model::coverage(recs) {
        Some(c) => {
            let _ = writeln!(
                h,
                "<div class=\"hero\"><div class=\"cov\">{c:.0}<small>%</small></div>\
                 <div class=\"covlabel\">hybrid key-exchange coverage: {kx_hybrid} of {kx_reach} reachable key-exchange targets negotiate ML-KEM with a client that offers it.</div></div>\
                 <div class=\"bar\"><span style=\"width:{c:.1}%\"></span></div>"
            );
        }
        None => h.push_str("<div class=\"hero\"><div class=\"cov\">n/a</div><div class=\"covlabel\">No reachable key-exchange targets in these files.</div></div>\n"),
    }

    // Counts by status, kind, tag.
    let mut by_status: BTreeMap<u8, (Status, usize)> = BTreeMap::new();
    let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_tag: BTreeMap<String, usize> = BTreeMap::new();
    for r in recs {
        by_status.entry(r.status.rank()).or_insert((r.status, 0)).1 += 1;
        *by_kind.entry(r.kind.as_str()).or_default() += 1;
        *by_tag.entry(r.tag.clone().unwrap_or_else(|| "(none)".into())).or_default() += 1;
    }
    h.push_str("<div class=\"groups\">");
    h.push_str("<div class=\"card\"><h3>By status</h3><table>");
    for (s, n) in by_status.values() {
        let _ = write!(h, "<tr><td><span class=\"pill s-{0}\">{0}</span></td><td class=\"n\">{1}</td></tr>", s.as_str(), n);
    }
    h.push_str("</table></div><div class=\"card\"><h3>By kind</h3><table>");
    for (k, n) in &by_kind {
        let _ = write!(h, "<tr><td>{}</td><td class=\"n\">{}</td></tr>", esc(k), n);
    }
    h.push_str("</table></div><div class=\"card\"><h3>By tag</h3><table>");
    for (t, n) in &by_tag {
        let _ = write!(h, "<tr><td>{}</td><td class=\"n\">{}</td></tr>", esc(t), n);
    }
    h.push_str("</table></div></div>\n");

    // PQ-intolerant banner.
    let intolerant: Vec<&ScanRecord> = recs.iter().filter(|r| r.pq_intolerant == Some(true)).collect();
    if !intolerant.is_empty() {
        let _ = write!(
            h,
            "<div class=\"banner\"><strong>{} endpoint{} already break{} for post-quantum clients</strong>",
            intolerant.len(),
            if intolerant.len() == 1 { "" } else { "s" },
            if intolerant.len() == 1 { "s" } else { "" }
        );
        let names: Vec<String> = intolerant.iter().map(|r| format!("<code>{}</code>", esc(&r.target))).collect();
        h.push_str(&names.join(", "));
        h.push_str("</div>\n");
    }

    // Support without selection.
    let classical_pick: Vec<&ScanRecord> = recs.iter().filter(|r| model::selects_classical(r)).collect();
    if !classical_pick.is_empty() {
        let n = classical_pick.len();
        let _ = write!(
            h,
            "<div class=\"banner\"><strong>{n} endpoint{} support{} hybrid but choose{} a classical group when the client offers both</strong>",
            if n == 1 { "" } else { "s" },
            if n == 1 { "s" } else { "" },
            if n == 1 { "s" } else { "" }
        );
        let names: Vec<String> = classical_pick
            .iter()
            .map(|r| format!("<code>{}</code> ({})", esc(&r.target), esc(r.default_group.as_deref().unwrap_or(""))))
            .collect();
        h.push_str(&names.join(", "));
        h.push_str("</div>\n");
    }

    // Target table.
    let mut rows: Vec<&ScanRecord> = recs.iter().collect();
    rows.sort_by(|a, b| a.status.rank().cmp(&b.status.rank()).then_with(|| a.target.cmp(&b.target)));
    let _ = write!(h, "<h2>Targets ({})</h2>\n<div class=\"tablewrap\"><table class=\"rows\"><thead><tr>", rows.len());
    for col in ["Target", "Kind", "Tag", "Status", "Hybrid", "X25519 open", "P-256 open", "TLS 1.3", "TLS 1.2", "Default group", "Keys", "Fix"] {
        let _ = write!(h, "<th>{col}</th>");
    }
    h.push_str("</tr></thead><tbody>\n");
    for r in rows {
        let _ = writeln!(
            h,
            "<tr><td class=\"t\">{}</td><td>{}</td><td>{}</td><td><span class=\"pill s-{}\">{}</span></td>\
             <td class=\"{}\">{}</td><td class=\"{}\">{}</td><td class=\"{}\">{}</td><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td class=\"keys\">{}</td>\
             <td class=\"fix\">{}{}</td></tr>",
            esc(&r.target),
            esc(r.kind.as_str()),
            esc(r.tag.as_deref().unwrap_or("")),
            r.status.as_str(),
            r.status.as_str(),
            if model::selects_classical(r) { "bad" } else { yn_class(r.hybrid, true) },
            hybrid_cell(r),
            yn_class(r.x25519_open, false),
            yn(r.x25519_open),
            yn_class(r.p256_open, false),
            yn(r.p256_open),
            yn_class(r.tls13, true),
            yn(r.tls13),
            yn(r.tls12),
            default_cell(r),
            esc(&r.keys.join(", ")),
            esc(&r.fix),
            r.error.as_deref().map(|e| format!("<div class=\"err\">{}</div>", esc(e))).unwrap_or_default(),
        );
    }
    h.push_str("</tbody></table></div>\n");

    // Code findings.
    if !inputs.findings.is_empty() {
        let mut per_rule: BTreeMap<&str, usize> = BTreeMap::new();
        for f in &inputs.findings {
            *per_rule.entry(&f.rule).or_default() += 1;
        }
        let _ = write!(h, "<h2>Code findings ({})</h2>\n<div class=\"groups\"><div class=\"card\"><h3>By rule</h3><table>", inputs.findings.len());
        for (rule, n) in &per_rule {
            let _ = write!(h, "<tr><td>{}</td><td class=\"n\">{}</td></tr>", esc(rule), n);
        }
        h.push_str("</table></div></div>\n<div class=\"tablewrap\" style=\"margin-top:16px\"><table class=\"rows\"><thead><tr><th>Rule</th><th>File</th><th>Line</th></tr></thead><tbody>\n");
        for f in inputs.findings.iter().take(200) {
            let line = match &f.commit {
                Some(c) => format!("commit {}", esc(&c.chars().take(12).collect::<String>())),
                None => f.line.to_string(),
            };
            let _ = writeln!(h, "<tr><td>{}</td><td class=\"t\">{}</td><td>{}</td></tr>", esc(&f.rule), esc(&f.file), line);
        }
        h.push_str("</tbody></table></div>\n");
        if inputs.findings.len() > 200 {
            let _ = writeln!(h, "<p class=\"mute\">Showing 200 of {} findings.</p>", inputs.findings.len());
        }
    }

    h.push_str("<footer>Generated by qday. Red: no hybrid key exchange, hybrid supported but a classical group chosen when the client offers both, or breaks for post-quantum clients, or a weak key on a key-only target. Amber: hybrid offered but classical groups or interim keys remain. Green: hybrid only, strong keys, TLS 1.3.</footer>\n");
    h.push_str("</main></body></html>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Kind;

    #[test]
    fn flags_support_without_selection() {
        let mut r = ScanRecord::new("pick-classical:443", Kind::Tls, None);
        r.reachable = true;
        r.tls13 = Some(true);
        r.hybrid = Some(true);
        r.hybrid_groups = vec!["X25519MLKEM768".into()];
        r.x25519_open = Some(true);
        r.p256_open = Some(false);
        r.pq_intolerant = Some(false);
        r.default_group = Some("X25519".into());
        r.key_grade = Some(crate::model::Grade::Strong);
        let html = render(&Inputs { records: vec![r.finish()], findings: vec![] });
        assert!(html.contains("1 endpoint supports hybrid but chooses a classical group"), "{html}");
        assert!(html.contains("<code>pick-classical:443</code> (X25519)"));
        assert!(html.contains("supported, not chosen"));
        assert!(html.contains("0 of 1 reachable key-exchange targets negotiate ML-KEM"));
    }

    #[test]
    fn escapes_and_sorts() {
        let mut a = ScanRecord::new("<script>alert(1)</script>:443", Kind::Tls, Some("x\"y".into()));
        a.reachable = true;
        a.hybrid = Some(true);
        a.key_grade = Some(crate::model::Grade::Strong);
        a.tls13 = Some(true);
        a.x25519_open = Some(false);
        a.p256_open = Some(false);
        let a = a.finish();
        let mut b = ScanRecord::new("red.example:443", Kind::Tls, None);
        b.reachable = true;
        b.hybrid = Some(false);
        b.pq_intolerant = Some(true);
        let b = b.finish();
        let html = render(&Inputs {
            records: vec![a, b],
            findings: vec![CodeFinding { rule: "jwt-es256".into(), file: "a<b>.rs".into(), line: 3, commit: None }],
        });
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("a&lt;b&gt;.rs"));
        assert!(html.find("red.example").unwrap() < html.find("&lt;script&gt;").unwrap());
        assert!(html.contains("already breaks for post-quantum clients"));
        assert!(html.contains(">50<small>"));
        assert!(!html.contains("http://") && !html.contains("https://"));
    }
}
