//! End-to-end tests that need no fixtures: they run the qday binary against
//! local sockets and temporary files.

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

fn qday(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qday")).args(args).output().expect("run qday")
}

fn tmpdir(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("qday-test-{}-{}-{}", std::process::id(), name, N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn read_json(p: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// A TCP server that reads the ClientHello and closes: TCP works, TLS never does.
/// Returns the port and a handle yielding every byte received.
fn hello_sink() -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut all = Vec::new();
        l.set_nonblocking(false).unwrap();
        // The scan makes five probes.
        for _ in 0..5 {
            let Ok((mut c, _)) = l.accept() else { break };
            c.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
            let mut buf = [0u8; 4096];
            if let Ok(n) = c.read(&mut buf) {
                all.extend_from_slice(&buf[..n]);
            }
        }
        all
    });
    (port, h)
}

#[test]
fn t3_t4_t13_unreachable_sni_and_fail_on() {
    let d = tmpdir("scan");
    let (port, sink) = hello_sink();
    // A closed port next to the sink: reserve and drop one.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let ep = d.join("endpoints.txt");
    std::fs::write(&ep, format!("# test\n\nother.name@127.0.0.1:{port} #tag=origin\n127.0.0.1:{dead}\n")).unwrap();
    let out = d.join("results.json");
    let o = qday(&["scan", "--endpoints", s(&ep), "--out", s(&out), "--fail-on", "red", "--timeout-secs", "2", "--jobs", "1"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));

    // Test 4: connects to the IP and sends other.name as SNI.
    let hello = sink.join().unwrap();
    assert!(hello.windows(10).any(|w| w == b"other.name"), "SNI missing from ClientHello");

    let v = read_json(&out);
    let recs = v.as_array().unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0]["target"], format!("other.name@127.0.0.1:{port}"));
    assert_eq!(recs[0]["tag"], "origin");
    assert_eq!(recs[0]["status"], "red");
    assert!(recs[0]["error"].as_str().unwrap().starts_with("legacy only"));
    // Test 3: unreachable host has reachable false and an error, and the run finished.
    assert_eq!(recs[1]["reachable"], false);
    assert!(recs[1]["error"].is_string());
    assert_eq!(recs[1]["status"], "unknown");

    // Without --fail-on the same scan exits 0.
    let (port2, _sink2) = hello_sink();
    std::fs::write(&ep, format!("127.0.0.1:{port2}\n")).unwrap();
    let o = qday(&["scan", "--endpoints", s(&ep), "--out", s(&out), "--timeout-secs", "2"]);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn fail_on_classical_open() {
    let d = tmpdir("classical-open");
    let ep = d.join("endpoints.txt");
    let out = d.join("results.json");
    // An unreachable target is not evidence that classical key exchange is open.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::write(&ep, format!("127.0.0.1:{dead}\n")).unwrap();
    let o = qday(&["scan", "--endpoints", s(&ep), "--out", s(&out), "--fail-on", "classical-open", "--timeout-secs", "2"]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));

    // A reachable server with no hybrid group fails the gate and is named on stderr.
    let (port, _sink) = hello_sink();
    std::fs::write(&ep, format!("127.0.0.1:{port}\n")).unwrap();
    let o = qday(&["scan", "--endpoints", s(&ep), "--out", s(&out), "--fail-on", "classical-open", "--timeout-secs", "2"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("classical key exchange still accepted"));
}

fn record(target: &str, kind: &str, status: &str, hybrid: Option<bool>) -> serde_json::Value {
    // A hybrid record chose hybrid; a record with classical default_group and hybrid true
    // is the "supports hybrid, chooses classical" case, which is red.
    let default_group = if hybrid == Some(true) { "X25519MLKEM768" } else { "X25519" };
    serde_json::json!({
        "target": target, "kind": kind, "tag": null, "reachable": true, "tls13": true,
        "hybrid": hybrid, "x25519_open": false, "p256_open": false, "pq_intolerant": false,
        "default_group": default_group, "keys": ["ECDSA P-256"], "key_grade": "weak",
        "status": status, "fix": "x", "error": null
    })
}

#[test]
fn t11_diff() {
    let d = tmpdir("diff");
    let old = d.join("old.json");
    let new = d.join("new.json");
    std::fs::write(&old, serde_json::to_string(&vec![
        record("a:443", "tls", "red", Some(false)),
        record("b:443", "tls", "red", Some(false)),
        record("c:443", "tls", "green", Some(true)),
    ]).unwrap()).unwrap();
    std::fs::write(&new, serde_json::to_string(&vec![
        record("a:443", "tls", "red", Some(false)),
        record("b:443", "tls", "amber", Some(true)),
        record("c:443", "tls", "red", Some(false)),
    ]).unwrap()).unwrap();
    let o = qday(&["diff", "--old", s(&old), "--new", s(&new)]);
    assert_eq!(o.status.code(), Some(0));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("New reds (1):\n  c:443"), "{text}");
    assert!(text.contains("Fixed (1):\n  b:443"), "{text}");
    assert!(text.contains("Still red (1):\n  a:443"), "{text}");
    assert!(text.contains("Red: 2 \u{2192} 2 (1 fixed, 1 new)."), "{text}");
    let o = qday(&["diff", "--old", s(&old), "--new", s(&new), "--fail-on", "new-red"]);
    assert_eq!(o.status.code(), Some(2));
    let o = qday(&["diff", "--old", s(&old), "--new", s(&old), "--fail-on", "new-red"]);
    assert_eq!(o.status.code(), Some(0));
}

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=qday", "-c", "user.email=qday@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn t10_code_one_finding_per_rule_and_no_text() {
    let d = tmpdir("code");
    let repo = d.join("repo");
    std::fs::create_dir_all(repo.join("cfg")).unwrap();
    std::fs::write(repo.join("app.env"), "DATABASE_URL=postgres://app:hunter2@db/app?sslmode=require\n").unwrap();
    std::fs::write(repo.join("auth.yaml"), "jwt:\n  alg: ES256\n").unwrap();
    std::fs::write(repo.join("sign.toml"), "algorithm = \"EdDSA\"\n").unwrap();
    std::fs::write(repo.join("cfg/nginx.txt"), "ssl_ecdh_curve prime256v1;\n").unwrap();
    std::fs::write(repo.join("cfg/hosts"), "host ssh-ed25519 AAAAC3Nz\n").unwrap();
    std::fs::write(repo.join("cfg/hybrid.txt"), "ssl_ecdh_curve X25519MLKEM768;\n").unwrap();
    std::fs::write(repo.join("wg0.conf"), "[Interface]\nPrivateKey = cHJpdmF0ZQ==\n\n[Peer]\nPublicKey = cHVibGlj\nAllowedIPs = 10.0.0.0/8\n").unwrap();
    std::fs::write(repo.join(".gitignore"), "ignored.txt\n").unwrap();
    std::fs::write(repo.join("ignored.txt"), "ES256 ES256\n").unwrap();
    std::fs::write(repo.join("blob.bin"), b"ES256\0\0\0").unwrap();

    git(&repo, &["init", "-q"]);
    std::fs::write(repo.join("secrets.enc.yaml"), "sops:\n  age:\n    - recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgp\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "add encrypted secrets"]);

    let out = d.join("code.json");
    let o = qday(&["code", "--repos", s(&repo), "--history", "--out", s(&out)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let raw = std::fs::read_to_string(&out).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mut rules: Vec<&str> = v.as_array().unwrap().iter().map(|f| f["rule"].as_str().unwrap()).collect();
    rules.sort();
    assert_eq!(rules, vec!["age-in-history", "curve-25519", "curve-p256", "jwt-eddsa", "jwt-es256", "pg-sslmode", "wg-no-psk"]);
    for secret in ["hunter2", "postgres://", "AAAAC3Nz", "age1q", "prime256v1"] {
        assert!(!raw.contains(secret), "code.json leaked {secret}");
    }

    // Deleting the file does not remove it from history: both commits are reported.
    std::fs::remove_file(repo.join("secrets.enc.yaml")).unwrap();
    git(&repo, &["commit", "-q", "-am", "remove secrets"]);
    let o = qday(&["code", "--repos", s(&repo), "--history", "--out", s(&out)]);
    assert!(o.status.success());
    let v = read_json(&out);
    let age = v.as_array().unwrap().iter().filter(|f| f["rule"] == "age-in-history").count();
    assert_eq!(age, 2);
}

#[test]
fn t5_t12_report_and_cbom() {
    let d = tmpdir("report");
    let results = d.join("results.json");
    let mut j = record("jwks:https://id.example/jwks", "jwks", "red", None);
    j["tls13"] = serde_json::Value::Null;
    std::fs::write(&results, serde_json::to_string(&vec![
        record("a:443", "tls", "red", Some(false)),
        record("<b>:443", "tls", "green", Some(true)),
        record("c:443", "tls", "amber", Some(true)),
        record("ssh://d:22", "ssh", "red", Some(false)),
        j,
    ]).unwrap()).unwrap();
    let code = d.join("code.json");
    std::fs::write(&code, r#"[{"rule":"jwt-es256","file":"auth.yaml","line":2}]"#).unwrap();

    let html = d.join("web/index.html");
    let o = qday(&["report", "--in", s(&results), s(&code), "--out", s(&html)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let page = std::fs::read_to_string(&html).unwrap();
    // Hand count: 2 hybrid of 4 reachable key-exchange targets.
    assert!(page.contains(">50<small>%"), "coverage number");
    assert!(!page.contains("<script") && !page.contains("http://") && !page.contains("https://cdn"));
    assert!(page.contains("&lt;b&gt;:443"));
    assert!(page.contains("Code findings (1)"));

    let cbom = d.join("cbom.json");
    let o = qday(&["cbom", "--in", s(&results), s(&code), "--out", s(&cbom)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v = read_json(&cbom);
    assert_eq!(v["bomFormat"], "CycloneDX");
    assert_eq!(v["specVersion"], "1.6");
    assert_eq!(v["components"].as_array().unwrap().len(), 6);

    // report skips the CBOM if it is in the --in glob.
    let o = qday(&["report", "--in", s(&results), s(&cbom), "--out", s(&html)]);
    assert!(o.status.success());
}

#[test]
fn t9_forge_requires_staging() {
    let o = qday(&["forge", "--key", "x.pem", "--claims", "{}"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--staging"));
    let key = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p256.key");
    let o = qday(&["forge", "--staging", "--key", key, "--claims", r#"{"sub":"demo"}"#]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.starts_with("SIMULATION:"));
    assert!(text.contains("ES256"));
}
