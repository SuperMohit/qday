//! qday: inventory public-key cryptography and show what a Q-Day attacker would
//! read or forge. CLI and dispatch, owned by WP0.

mod capture;
mod cbom;
mod code;
mod diff;
mod forge;
mod hrr;
mod k8s;
mod keyonly;
mod keys;
mod ledger;
mod model;
mod preamble;
mod ready;
mod report;
mod send;
mod ssh;
mod target;
mod tls;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use model::{Kind, ScanRecord, Status};
use target::Target;

#[derive(Parser)]
#[command(name = "qday", version, about = "Inventory public-key cryptography and show what a Q-Day attacker would read or forge.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOnScan {
    /// Any red record.
    Red,
    /// Any reachable key-exchange target that still completes a handshake without ML-KEM
    /// (no hybrid group, or X25519 or P-256 alone still accepted). Use it to check that
    /// hybrid is enforced.
    ClassicalOpen,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOnReady {
    /// Any session whose client offered no hybrid group.
    WouldBlock,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOnDiff {
    NewRed,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan every target in the endpoint list.
    Scan {
        #[arg(long)]
        endpoints: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Exit 2 if any record has this status.
        #[arg(long, value_enum)]
        fail_on: Option<FailOnScan>,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
        /// Targets scanned at once; 1 scans one after another.
        #[arg(long, default_value_t = 8)]
        jobs: usize,
    },
    /// Grade the certificates in Kubernetes TLS secrets (current context, read-only).
    K8s {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Build the HTML dashboard from scan records and code findings.
    Report {
        #[arg(long = "in", num_args = 1.., required = true)]
        inputs: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Make one demo HTTPS request and log its session keys to SSLKEYLOGFILE.
    Send {
        #[arg(long)]
        url: String,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// SIMULATION: decide which recorded sessions a Q-Day attacker could read.
    Decrypt {
        #[arg(long)]
        pcap: PathBuf,
        #[arg(long)]
        keylog: PathBuf,
        /// Groups the simulated attacker has broken.
        #[arg(long, value_delimiter = ',', default_value = "x25519,p256")]
        broken: Vec<String>,
    },
    /// Share of recorded TLS sessions that used hybrid key exchange.
    Coverage {
        #[arg(long)]
        pcap: PathBuf,
    },
    /// Which clients a server would block if it required hybrid key exchange.
    Ready {
        #[arg(long)]
        pcap: PathBuf,
        #[arg(long, value_enum)]
        fail_on: Option<FailOnReady>,
    },
    /// Bytes already sent over classical key exchange, from an access log.
    Ledger {
        #[arg(long)]
        access_log: PathBuf,
        /// 1-based column holding the negotiated group.
        #[arg(long)]
        group_field: usize,
        /// 1-based column holding the bytes sent.
        #[arg(long)]
        bytes_field: usize,
    },
    /// SIMULATION: sign a JWT with your own staging key.
    Forge {
        /// Required: confirms this is your own staging key.
        #[arg(long)]
        staging: bool,
        #[arg(long)]
        key: PathBuf,
        /// Claims as a JSON file path or an inline JSON object.
        #[arg(long)]
        claims: String,
        /// Staging API to call with the forged token.
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Find weak crypto settings in source and config files.
    Code {
        #[arg(long, num_args = 1.., required = true)]
        repos: Vec<PathBuf>,
        /// Also search Git history for secrets encrypted to X25519 (age, SOPS).
        #[arg(long)]
        history: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// New, fixed and still-open red findings between two scan files.
    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
        #[arg(long, value_enum)]
        fail_on: Option<FailOnDiff>,
    },
    /// Write a CycloneDX 1.6 CBOM from scan records and code findings.
    Cbom {
        #[arg(long = "in", num_args = 1.., required = true)]
        inputs: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(e) => {
            eprintln!("qday: error: {e:#}");
            ExitCode::from(1)
        }
    }
}

/// Ok(false) means a --fail-on condition matched.
fn run(cmd: Cmd) -> Result<bool> {
    match cmd {
        Cmd::Scan { endpoints, out, fail_on, timeout_secs, jobs } => {
            let text = std::fs::read_to_string(&endpoints).with_context(|| format!("read {}", endpoints.display()))?;
            let targets = target::parse_endpoints(&text)?;
            let records = scan_all(&targets, Duration::from_secs(timeout_secs), jobs);
            write_json(&out, &records)?;
            print_summary(&records);
            let matched = match fail_on {
                None => false,
                Some(FailOnScan::Red) => records.iter().any(|r| r.status == Status::Red),
                Some(FailOnScan::ClassicalOpen) => {
                    let open: Vec<&ScanRecord> = records.iter().filter(|r| model::accepts_classical(r)).collect();
                    for r in &open {
                        eprintln!("  classical key exchange still accepted: {}", r.target);
                    }
                    !open.is_empty()
                }
            };
            Ok(!matched)
        }
        Cmd::K8s { out, timeout_secs } => {
            let records = k8s::scan(Duration::from_secs(timeout_secs))?;
            write_json(&out, &records)?;
            print_summary(&records);
            Ok(true)
        }
        Cmd::Report { inputs, out } => {
            let inputs = report::load_inputs(&inputs)?;
            let html = report::render(&inputs);
            write_file(&out, html.as_bytes())?;
            eprintln!("wrote {}", out.display());
            Ok(true)
        }
        Cmd::Send { url, timeout_secs } => send::run(&url, Duration::from_secs(timeout_secs)).map(|_| true),
        Cmd::Decrypt { pcap, keylog, broken } => capture::decrypt(&pcap, &keylog, &broken).map(|_| true),
        Cmd::Coverage { pcap } => capture::coverage(&pcap).map(|_| true),
        Cmd::Ready { pcap, fail_on } => {
            let none_blocked = ready::run(&pcap)?;
            Ok(none_blocked || fail_on.is_none())
        }
        Cmd::Ledger { access_log, group_field, bytes_field } => {
            ledger::run(&access_log, group_field, bytes_field).map(|_| true)
        }
        Cmd::Forge { staging, key, claims, url, timeout_secs } => {
            forge::run(staging, &key, &claims, url.as_deref(), Duration::from_secs(timeout_secs)).map(|_| true)
        }
        Cmd::Code { repos, history, out } => {
            let findings = code::scan(&repos, history)?;
            write_json(&out, &findings)?;
            eprintln!("{} code findings written to {}", findings.len(), out.display());
            Ok(true)
        }
        Cmd::Diff { old, new, fail_on } => {
            let d = diff::run(&old, &new)?;
            let matched = matches!(fail_on, Some(FailOnDiff::NewRed)) && !d.new_red.is_empty();
            Ok(!matched)
        }
        Cmd::Cbom { inputs, out } => {
            let inputs = report::load_inputs(&inputs)?;
            let doc = cbom::build(&inputs);
            write_json(&out, &doc)?;
            eprintln!("wrote {}", out.display());
            Ok(true)
        }
    }
}

pub fn scan_target(t: &Target, timeout: Duration) -> ScanRecord {
    match t.kind {
        Kind::Tls => tls::scan(t, Kind::Tls, &tls::plain_connector(t, timeout)),
        Kind::Postgres | Kind::Mysql | Kind::Smtp => tls::scan(t, t.kind, &preamble::connector(t, t.kind, timeout)),
        Kind::Ssh => ssh::scan(t, timeout),
        Kind::Jwks => keyonly::scan_jwks(t, timeout),
        Kind::Dnssec => keyonly::scan_dnssec(t, timeout),
        Kind::Dkim => keyonly::scan_dkim(t, timeout),
        Kind::K8sSecret => ScanRecord::new(t.display(), t.kind, t.tag.clone()).finish(),
    }
}

/// Scan with a small worker pool; records keep the endpoint list's order.
fn scan_all(targets: &[Target], timeout: Duration, jobs: usize) -> Vec<ScanRecord> {
    let slots: Vec<Mutex<Option<ScanRecord>>> = targets.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..jobs.clamp(1, 64).min(targets.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(t) = targets.get(i) else { break };
                    let rec = scan_target(t, timeout);
                    eprintln!("  {:<8} {}", rec.status.as_str(), rec.target);
                    *slots[i].lock().unwrap() = Some(rec);
                }
            });
        }
    });
    slots.into_iter().map(|m| m.into_inner().unwrap().expect("every target scanned")).collect()
}

fn print_summary(records: &[ScanRecord]) {
    let count = |s: Status| records.iter().filter(|r| r.status == s).count();
    let cov = model::coverage(records).map_or("n/a".to_string(), |c| format!("{c:.0}%"));
    eprintln!(
        "{} targets: {} red, {} amber, {} green, {} unknown. Hybrid coverage {}.",
        records.len(),
        count(Status::Red),
        count(Status::Amber),
        count(Status::Green),
        count(Status::Unknown),
        cov
    );
}

pub fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}

pub fn write_json<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> Result<()> {
    let mut buf = Vec::new();
    serde_json::to_writer_pretty(&mut buf, value)?;
    buf.push(b'\n');
    write_file(path, &buf)
}
