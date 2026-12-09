//! Enforcement readiness: who would break if a server required hybrid key exchange.
//!
//! Requiring ML-KEM (dropping X25519 and P-256 from a server's groups, or a
//! runtime block such as Shirudo's tls-pqc-kex upatch) removes key exchanges
//! and adds none. Before turning it on, read the ClientHellos in a capture and
//! sort every session by what the client offered, not only what the server chose:
//!
//! - hybrid: a hybrid group was negotiated; nothing changes.
//! - server fix: the client offered a hybrid group, the server chose a classical
//!   one. Enabling hybrid on the server fixes it and blocks nobody.
//! - would block: the client offered no hybrid group and the server answered
//!   with a classical one. Requiring hybrid ends these sessions until the
//!   client is upgraded.
//! - refused: the client offered no hybrid group and no ServerHello came back.
//!   The server already turns it away (or the capture missed the reply).
//!
//! Only clients seen in the capture are counted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;

use crate::capture::{Group, tshark};
use crate::model::{GroupClass, group_class, group_name, parse_group};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Session {
    pub server: String,
    pub client: String,
    /// Groups from the ClientHello's supported_groups and key_share extensions.
    pub offered: BTreeSet<u16>,
    pub saw_client_hello: bool,
    /// The last ServerHello's group, if one was captured.
    pub chosen: Option<Group>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Hybrid,
    ServerFix,
    WouldBlock,
    /// No hybrid offered and no ServerHello: already refused, or the reply was not captured.
    Refused,
    /// No ClientHello, no ServerHello, or a group qday does not know.
    Incomplete,
}

fn offers_hybrid(s: &Session) -> bool {
    s.offered.iter().any(|c| group_class(*c) == GroupClass::Hybrid)
}

pub fn classify(s: &Session) -> Readiness {
    if !s.saw_client_hello {
        return Readiness::Incomplete;
    }
    if !offers_hybrid(s) {
        return if s.chosen.is_some() { Readiness::WouldBlock } else { Readiness::Refused };
    }
    match &s.chosen {
        Some(Group::Code(c)) if group_class(*c) == GroupClass::Hybrid => Readiness::Hybrid,
        Some(Group::Code(c)) if group_class(*c) != GroupClass::Unknown => Readiness::ServerFix,
        _ => Readiness::Incomplete,
    }
}

fn run_tshark(pcap: &Path) -> Result<String> {
    let p = pcap.to_string_lossy();
    tshark(&[
        "-r", &p, "-Y", "tls.handshake.type == 1 || tls.handshake.type == 2", "-T", "fields",
        "-e", "tcp.stream",
        "-e", "tls.handshake.type",
        "-e", "ip.src", "-e", "ipv6.src",
        "-e", "ip.dst", "-e", "ipv6.dst",
        "-e", "tcp.dstport",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.extensions_supported_group",
        "-e", "tls.handshake.extensions_key_share_group",
        "-e", "tls.handshake.server_named_curve",
    ])
}

fn values(field: &str) -> impl DoubleEndedIterator<Item = &str> {
    field.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn first(a: &str, b: &str) -> String {
    values(a).chain(values(b)).next().unwrap_or("?").to_string()
}

/// Parse the tshark output into one session per TCP stream.
/// The server label comes from the ClientHello: `sni (addr:port)` or `addr:port`.
pub fn parse(out: &str) -> BTreeMap<u64, Session> {
    let mut m: BTreeMap<u64, Session> = BTreeMap::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("");
        let Ok(stream) = get(0).trim().parse::<u64>() else { continue };
        let types: Vec<&str> = values(get(1)).collect();
        let s = m.entry(stream).or_default();
        if types.contains(&"1") {
            s.saw_client_hello = true;
            s.client = first(get(2), get(3));
            let addr = first(get(4), get(5));
            let addr = if addr.contains(':') { format!("[{addr}]") } else { addr };
            let hostport = format!("{addr}:{}", get(6).trim());
            s.server = match values(get(7)).next() {
                Some(sni) => format!("{sni} ({hostport})"),
                None => hostport,
            };
            s.offered.extend(values(get(8)).chain(values(get(9))).filter_map(parse_group));
        } else if types.contains(&"2") {
            // TLS 1.3 key share, else TLS 1.2 named curve. After a HelloRetryRequest the last wins.
            let field = if values(get(9)).next().is_some() { get(9) } else { get(10) };
            if let Some(v) = values(field).next_back() {
                s.chosen = Some(parse_group(v).map(Group::Code).unwrap_or_else(|| Group::Raw(v.to_string())));
            }
        }
    }
    m
}

/// Sessions per client address, with every group that client offered.
pub type ClientTally = BTreeMap<String, (usize, BTreeSet<u16>)>;

#[derive(Debug, Default, PartialEq)]
pub struct ServerRow {
    pub server: String,
    pub hybrid: usize,
    pub server_fix: usize,
    pub would_block: usize,
    pub refused: usize,
    pub incomplete: usize,
    /// Would-block sessions per client, with the groups that client offered.
    pub blocked_clients: ClientTally,
    /// Refused sessions per client, with the groups that client offered.
    pub refused_clients: ClientTally,
}

impl ServerRow {
    pub fn verdict(&self) -> &'static str {
        if self.would_block > 0 {
            "NOT READY"
        } else if self.server_fix > 0 {
            "READY after enabling hybrid"
        } else if self.hybrid > 0 {
            "READY"
        } else {
            "NO DATA"
        }
    }
}

/// Sessions with no ClientHello have no server label; they are counted on their own.
pub fn rows(sessions: &BTreeMap<u64, Session>) -> (Vec<ServerRow>, usize) {
    let mut by: BTreeMap<String, ServerRow> = BTreeMap::new();
    let mut unlabeled = 0;
    for s in sessions.values() {
        if !s.saw_client_hello {
            unlabeled += 1;
            continue;
        }
        let row = by.entry(s.server.clone()).or_insert_with(|| ServerRow { server: s.server.clone(), ..Default::default() });
        match classify(s) {
            Readiness::Hybrid => row.hybrid += 1,
            Readiness::ServerFix => row.server_fix += 1,
            Readiness::Incomplete => row.incomplete += 1,
            Readiness::WouldBlock => {
                row.would_block += 1;
                tally(&mut row.blocked_clients, s);
            }
            Readiness::Refused => {
                row.refused += 1;
                tally(&mut row.refused_clients, s);
            }
        }
    }
    (by.into_values().collect(), unlabeled)
}

fn tally(clients: &mut ClientTally, s: &Session) {
    let e = clients.entry(s.client.clone()).or_default();
    e.0 += 1;
    e.1.extend(&s.offered);
}

fn print_clients(heading: &str, rows: &[ServerRow], pick: fn(&ServerRow) -> &ClientTally) {
    if rows.iter().all(|r| pick(r).is_empty()) {
        return;
    }
    println!("\n{heading}");
    for r in rows {
        for (client, (n, offered)) in pick(r) {
            println!("  {:<40} {client:<39} {n:>3} session(s)  offered: {}", r.server, names(offered));
        }
    }
}

fn names(groups: &BTreeSet<u16>) -> String {
    let known: Vec<String> = groups.iter().filter(|c| group_class(**c) != GroupClass::Unknown).map(|c| group_name(*c)).collect();
    if known.is_empty() { "no known groups".into() } else { known.join(", ") }
}

/// Print the readiness table. Returns false when any session would be blocked.
pub fn run(pcap: &Path) -> Result<bool> {
    let sessions = parse(&run_tshark(pcap)?);
    let (rows, unlabeled) = rows(&sessions);
    if rows.is_empty() {
        println!("No TLS ClientHello found in {}.", pcap.display());
        return Ok(true);
    }
    println!("If each server required hybrid key exchange (ML-KEM):\n");
    println!(
        "{:<40} {:>7} {:>11} {:>12} {:>8} {:>11}  verdict",
        "server", "hybrid", "server fix", "would block", "refused", "incomplete"
    );
    for r in &rows {
        println!(
            "{:<40} {:>7} {:>11} {:>12} {:>8} {:>11}  {}",
            r.server, r.hybrid, r.server_fix, r.would_block, r.refused, r.incomplete, r.verdict()
        );
    }
    print_clients("Would block: clients that offer no hybrid group (upgrade these first):", &rows, |r| &r.blocked_clients);
    print_clients(
        "Refused: clients that offer no hybrid group and got no ServerHello (already failing, or the reply was not captured):",
        &rows,
        |r| &r.refused_clients,
    );
    if rows.iter().any(|r| r.server_fix > 0) {
        println!("\n\"server fix\": the client offered hybrid but the server chose a classical group. Enable X25519MLKEM768 on the server.");
    }
    if unlabeled > 0 {
        println!("\n{unlabeled} stream(s) had a ServerHello but no ClientHello (capture started mid-handshake) and were skipped.");
    }
    let total_block: usize = rows.iter().map(|r| r.would_block).sum();
    let ready = rows.iter().filter(|r| r.verdict().starts_with("READY")).count();
    println!("\n{ready} of {} server(s) can require hybrid without blocking a client in this capture; {total_block} session(s) would be blocked.", rows.len());
    println!("Clients missing from the capture are not counted.");
    Ok(total_block == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // tcp.stream, type, ip.src, ipv6.src, ip.dst, ipv6.dst, dstport, sni, supported_groups, key_share, named_curve
    const OUT: &str = "\
0\t1\t172.22.0.1\t\t172.22.0.5\t\t8443\tlocalhost\t0x11ec,0x001d,0x0017,0x0018\t4588,29\t
0\t2\t172.22.0.5\t\t172.22.0.1\t\t58894\t\t\t29\t
1\t1\t172.22.0.1\t\t172.22.0.2\t\t8444\tlocalhost\t0x11ec,0x001d,0x0017,0x0018\t4588,29\t
1\t2\t172.22.0.2\t\t172.22.0.1\t\t63778\t\t\t4588\t
2\t1\t10.0.0.9\t\t172.22.0.2\t\t8444\tlocalhost\t0x001d,0x0017\t29\t
2\t2\t172.22.0.2\t\t10.0.0.9\t\t50000\t\t\t29\t
3\t1\t\tfd00::7\t\tfd00::1\t443\t\t0x0a0a,0x001d\t\t
4\t2,11,12,14\t172.22.0.2\t\t10.0.0.9\t\t50001\t\t\t\t23
5\t1\t10.0.0.3\t\t172.22.0.9\t\t443\t\t0x11ec,0x001d\t4588\t
";

    #[test]
    fn parses_client_and_server_hello() {
        let m = parse(OUT);
        assert_eq!(m[&0].server, "localhost (172.22.0.5:8443)");
        assert_eq!(m[&0].client, "172.22.0.1");
        assert!(m[&0].offered.contains(&4588) && m[&0].offered.contains(&24));
        assert_eq!(m[&0].chosen, Some(Group::Code(29)));
        assert_eq!(m[&3].server, "[fd00::1]:443");
        assert_eq!(m[&3].client, "fd00::7");
        assert_eq!(m[&4].chosen, Some(Group::Code(23)), "TLS 1.2 flight with several handshake types");
        assert!(!m[&4].saw_client_hello);
    }

    #[test]
    fn classifies_by_what_the_client_offered() {
        let m = parse(OUT);
        assert_eq!(classify(&m[&0]), Readiness::ServerFix);
        assert_eq!(classify(&m[&1]), Readiness::Hybrid);
        assert_eq!(classify(&m[&2]), Readiness::WouldBlock);
        assert_eq!(classify(&m[&3]), Readiness::Refused, "GREASE is not hybrid; no ServerHello");
        assert_eq!(classify(&m[&4]), Readiness::Incomplete);
        assert_eq!(classify(&m[&5]), Readiness::Incomplete, "no ServerHello captured");
    }

    #[test]
    fn rows_and_verdicts() {
        let (rows, unlabeled) = rows(&parse(OUT));
        assert_eq!(unlabeled, 1);
        let get = |s: &str| rows.iter().find(|r| r.server == s).unwrap();
        assert_eq!(get("localhost (172.22.0.5:8443)").verdict(), "READY after enabling hybrid");
        let b = get("localhost (172.22.0.2:8444)");
        assert_eq!((b.hybrid, b.would_block), (1, 1));
        assert_eq!(b.verdict(), "NOT READY");
        assert_eq!(b.blocked_clients["10.0.0.9"].0, 1);
        assert_eq!(names(&b.blocked_clients["10.0.0.9"].1), "P-256, X25519");
        let v6 = get("[fd00::1]:443");
        assert_eq!((v6.refused, v6.would_block), (1, 0));
        assert_eq!(v6.verdict(), "NO DATA", "no completed handshake to judge");
        assert_eq!(names(&v6.refused_clients["fd00::7"].1), "X25519");
        assert_eq!(get("172.22.0.9:443").verdict(), "NO DATA");
    }

    #[test]
    fn enforcing_server_with_refused_classical_client_is_ready() {
        // Like the tls-hybrid fixture: a hybrid client succeeds, an X25519-only client gets no ServerHello.
        let out = "1\t1\ta\t\tb\t\t443\t\t4588,29\t4588\t\n1\t2\tb\t\ta\t\t1\t\t\t4588\t\n2\t1\tc\t\tb\t\t443\t\t29\t29\t\n";
        let (rows, _) = rows(&parse(out));
        assert_eq!((rows[0].hybrid, rows[0].refused, rows[0].would_block), (1, 1, 0));
        assert_eq!(rows[0].verdict(), "READY");
    }

    #[test]
    fn pure_mlkem_counts_as_hybrid() {
        // A client offering only MLKEM768; the server picks it. Then a server that picks X25519
        // for a client that offered MLKEM1024 next to it.
        let out = "1\t1\ta\t\tb\t\t443\t\t0x0201\t513\t\n1\t2\tb\t\ta\t\t1\t\t\t513\t\n\
                   2\t1\ta\t\tc\t\t443\t\t0x0202,0x001d\t29\t\n2\t2\tc\t\ta\t\t1\t\t\t29\t\n";
        let m = parse(out);
        assert_eq!(classify(&m[&1]), Readiness::Hybrid);
        assert_eq!(classify(&m[&2]), Readiness::ServerFix);
    }

    #[test]
    fn hybrid_only_server_is_ready() {
        let m = parse("1\t1\ta\t\tb\t\t443\t\t4588\t4588\t\n1\t2\tb\t\ta\t\t1\t\t\t4588\t\n");
        let (rows, _) = rows(&m);
        assert_eq!(rows[0].verdict(), "READY");
    }
}
