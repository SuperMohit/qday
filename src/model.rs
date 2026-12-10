//! Shared types and the pure status() and fix() rules. Owned by WP0.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Tls,
    Postgres,
    Mysql,
    Smtp,
    Ssh,
    Jwks,
    Dnssec,
    Dkim,
    K8sSecret,
}

impl Kind {
    /// Kinds with a key exchange that qday probes.
    pub fn has_kx(self) -> bool {
        matches!(self, Kind::Tls | Kind::Postgres | Kind::Mysql | Kind::Smtp | Kind::Ssh)
    }

    /// Kinds whose key exchange runs over TLS.
    pub fn tls_based(self) -> bool {
        matches!(self, Kind::Tls | Kind::Postgres | Kind::Mysql | Kind::Smtp)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Tls => "tls",
            Kind::Postgres => "postgres",
            Kind::Mysql => "mysql",
            Kind::Smtp => "smtp",
            Kind::Ssh => "ssh",
            Kind::Jwks => "jwks",
            Kind::Dnssec => "dnssec",
            Kind::Dkim => "dkim",
            Kind::K8sSecret => "k8s_secret",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    Weak,
    Interim,
    Strong,
}

impl Grade {
    pub fn as_str(self) -> &'static str {
        match self {
            Grade::Weak => "weak",
            Grade::Interim => "interim",
            Grade::Strong => "strong",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Green,
    Amber,
    Red,
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Green => "green",
            Status::Amber => "amber",
            Status::Red => "red",
            Status::Unknown => "unknown",
        }
    }

    /// Sort order for the dashboard: red, amber, unknown, green.
    pub fn rank(self) -> u8 {
        match self {
            Status::Red => 0,
            Status::Amber => 1,
            Status::Unknown => 2,
            Status::Green => 3,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ScanRecord {
    pub target: String,
    pub kind: Kind,
    pub tag: Option<String>,
    pub reachable: bool,
    pub tls13: Option<bool>,
    /// TLS: completes a TLS 1.2 handshake. None in scan files written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12: Option<bool>,
    pub hybrid: Option<bool>,
    /// The post-quantum key exchanges the target supports. TLS: every ML-KEM group it
    /// completed a handshake with when offered alone, plus SecP384r1MLKEM1024 and MLKEM512
    /// support found by a HelloRetryRequest. SSH: every ML-KEM or sntrup method the server offers.
    /// Empty in scan files written before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hybrid_groups: Vec<String>,
    pub x25519_open: Option<bool>,
    pub p256_open: Option<bool>,
    pub pq_intolerant: Option<bool>,
    /// TLS: the group the server chose for a browser-like client that offers
    /// X25519MLKEM768, X25519, P-256 and P-384. Compare with `hybrid` for support
    /// versus selection.
    pub default_group: Option<String>,
    /// TLS: the server answered the browser-like client with a HelloRetryRequest before
    /// choosing `default_group`. True with a classical `default_group`: the server pushed a
    /// client that offered hybrid over to classical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_retry: Option<bool>,
    /// TLS: a client lists X25519MLKEM768 but sends only an X25519 key share. Some(true): the
    /// server asks for the hybrid share with a HelloRetryRequest. Some(false): it accepts the
    /// X25519 share. None: not asked (no X25519MLKEM768 support) or no clear answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries_to_hybrid: Option<bool>,
    pub keys: Vec<String>,
    pub key_grade: Option<Grade>,
    pub status: Status,
    pub fix: String,
    pub error: Option<String>,
}

impl ScanRecord {
    /// An empty record for a target; probes fill it in, then call finish().
    pub fn new(target: impl Into<String>, kind: Kind, tag: Option<String>) -> Self {
        ScanRecord {
            target: target.into(),
            kind,
            tag,
            reachable: false,
            tls13: None,
            tls12: None,
            hybrid: None,
            hybrid_groups: Vec::new(),
            x25519_open: None,
            p256_open: None,
            pq_intolerant: None,
            default_group: None,
            default_retry: None,
            retries_to_hybrid: None,
            keys: Vec::new(),
            key_grade: None,
            status: Status::Unknown,
            fix: String::new(),
            error: None,
        }
    }

    /// Compute status and fix from the other fields.
    pub fn finish(mut self) -> Self {
        self.status = status(&self);
        self.fix = fix(&self).to_string();
        self
    }
}

/// A finding from `qday code`. Never holds the matched text.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CodeFinding {
    pub rule: String,
    pub file: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

fn is_true(v: Option<bool>) -> bool {
    v == Some(true)
}

/// A reachable key-exchange target that still completes a handshake without ML-KEM:
/// it has no hybrid group, or it accepts a client that offers only X25519 or only P-256.
/// Green targets never match; amber ones match only when a classical group is open.
pub fn accepts_classical(r: &ScanRecord) -> bool {
    r.reachable
        && r.kind.has_kx()
        && (!is_true(r.hybrid) || is_true(r.x25519_open) || is_true(r.p256_open) || selects_classical(r))
}

/// Support without selection: a TLS target that has an ML-KEM group, but chose a
/// classical one for a browser-like client that offered X25519MLKEM768 too.
/// Clients that offer hybrid and classical groups, as browsers do, get no ML-KEM here.
///
/// `default_group` comes from the first probe that completed, in the order Default,
/// X25519, P-256, TLS 1.3, hybrid. Without pq_intolerant it is the Default or TLS 1.3
/// probe's choice (both offer X25519MLKEM768 first) or a hybrid group.
pub fn selects_classical(r: &ScanRecord) -> bool {
    r.reachable
        && r.kind.tls_based()
        && is_true(r.hybrid)
        && !is_true(r.pq_intolerant)
        && r.default_group
            .as_deref()
            .and_then(parse_group)
            .is_some_and(|g| matches!(group_class(g), GroupClass::Classical | GroupClass::Interim))
}

/// A target where a client that offers ML-KEM gets it.
pub fn negotiates_hybrid(r: &ScanRecord) -> bool {
    is_true(r.hybrid) && !selects_classical(r)
}

pub fn status(r: &ScanRecord) -> Status {
    if !r.reachable {
        return Status::Unknown;
    }
    if r.kind.has_kx() {
        if is_true(r.pq_intolerant) || !is_true(r.hybrid) || selects_classical(r) {
            return Status::Red;
        }
        let classical_open = is_true(r.x25519_open) || is_true(r.p256_open);
        let strong = r.key_grade == Some(Grade::Strong);
        let tls13_ok = !r.kind.tls_based() || is_true(r.tls13);
        if !classical_open && strong && tls13_ok {
            Status::Green
        } else {
            Status::Amber
        }
    } else {
        match r.key_grade {
            Some(Grade::Weak) => Status::Red,
            Some(Grade::Interim) => Status::Amber,
            Some(Grade::Strong) => Status::Green,
            None => Status::Unknown,
        }
    }
}

pub fn fix(r: &ScanRecord) -> &'static str {
    let not_hybrid = r.kind.has_kx() && !is_true(r.hybrid);
    if !r.reachable {
        "Check the endpoint list and network access."
    } else if is_true(r.pq_intolerant) {
        "Urgent: post-quantum clients fail here today. Check middleboxes and the TLS stack for large ClientHello handling."
    } else if selects_classical(r) {
        "Clients that offer X25519MLKEM768 and a classical group get the classical one here. Enable X25519MLKEM768 and put it ahead of X25519 and P-256 in the server\u{2019}s group order."
    } else if r.kind.tls_based() && r.tls13 == Some(false) {
        "Upgrade to TLS 1.3, then enable X25519MLKEM768."
    } else if r.kind == Kind::Postgres && not_hybrid {
        "Upgrade to PostgreSQL 18 and add X25519MLKEM768 to ssl_groups. Set clients to sslmode=verify-full."
    } else if r.kind == Kind::Mysql && not_hybrid {
        "Move to a MySQL build with OpenSSL 3.5+ and allow X25519MLKEM768 in tls_kex."
    } else if matches!(r.kind, Kind::Tls | Kind::Smtp) && not_hybrid {
        "Enable X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, or the load balancer\u{2019}s post-quantum policy)."
    } else if r.kind == Kind::Ssh && not_hybrid {
        "Update OpenSSH and enable mlkem768x25519-sha256."
    } else if is_true(r.x25519_open) || is_true(r.p256_open) {
        "Remove the X25519- and P-256-only groups once clients support hybrid."
    } else if r.kind == Kind::Dnssec && matches!(r.key_grade, Some(Grade::Weak) | Some(Grade::Interim)) {
        "No harvest-now risk: DNSSEC only signs. Move to algorithm 18 (ML-DSA-44) and retire the classical keys once your DNS provider signs with it; until then prefer algorithm 14 (P-384) with automated key rollovers."
    } else if matches!(r.key_grade, Some(Grade::Weak) | Some(Grade::Interim)) {
        "Re-key to RSA 3072+ or P-384 now; plan ML-DSA."
    } else if status(r) == Status::Green {
        "None."
    } else {
        "Review this target by hand; qday could not grade it."
    }
}

/// Coverage = key-exchange targets that negotiate hybrid with a client that offers it /
/// reachable key-exchange targets, as a percentage. A target that supports hybrid but
/// chooses classical does not count.
/// None when there are no reachable key-exchange targets.
pub fn coverage(records: &[ScanRecord]) -> Option<f64> {
    let reachable: Vec<_> = records.iter().filter(|r| r.kind.has_kx() && r.reachable).collect();
    if reachable.is_empty() {
        return None;
    }
    let hybrid = reachable.iter().filter(|r| negotiates_hybrid(r)).count();
    Some(100.0 * hybrid as f64 / reachable.len() as f64)
}

/// How a TLS named group fares against a Q-Day attacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupClass {
    /// X25519, P-256: broken on Q-Day.
    Classical,
    /// P-384, P-521: classical, but outside the default broken set.
    Interim,
    /// Groups with ML-KEM: the hybrids, and pure ML-KEM (MLKEM512/768/1024).
    /// Every check that says "hybrid" means "has ML-KEM".
    Hybrid,
    Unknown,
}

/// TLS named groups qday knows: code, name, class, and the --broken key that breaks it.
pub const GROUPS: &[(u16, &str, GroupClass, Option<&str>)] = &[
    (29, "X25519", GroupClass::Classical, Some("x25519")),
    (23, "P-256", GroupClass::Classical, Some("p256")),
    (24, "P-384", GroupClass::Interim, Some("p384")),
    (25, "P-521", GroupClass::Interim, Some("p521")),
    (4587, "SecP256r1MLKEM768", GroupClass::Hybrid, None),
    (4588, "X25519MLKEM768", GroupClass::Hybrid, None),
    (4589, "SecP384r1MLKEM1024", GroupClass::Hybrid, None),
    (0x0200, "MLKEM512", GroupClass::Hybrid, None),
    (0x0201, "MLKEM768", GroupClass::Hybrid, None),
    (0x0202, "MLKEM1024", GroupClass::Hybrid, None),
];

pub fn group_name(code: u16) -> String {
    GROUPS
        .iter()
        .find(|g| g.0 == code)
        .map(|g| g.1.to_string())
        .unwrap_or_else(|| format!("0x{code:04x}"))
}

pub fn group_class(code: u16) -> GroupClass {
    GROUPS.iter().find(|g| g.0 == code).map(|g| g.2).unwrap_or(GroupClass::Unknown)
}

/// Parse a group as tshark, nginx or a human writes it: `29`, `0x001d`, `x25519`,
/// `prime256v1`, `X25519MLKEM768`, `x25519 (29)`.
pub fn parse_group(s: &str) -> Option<u16> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let (Some(open), true) = (s.rfind('('), s.ends_with(')')) {
        if let Some(n) = parse_group(&s[open + 1..s.len() - 1]) {
            return Some(n);
        }
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u16::from_str_radix(hex, 16).ok();
    }
    if let Ok(n) = s.parse::<u16>() {
        return Some(n);
    }
    let norm: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    Some(match norm.as_str() {
        "x25519" => 29,
        "secp256r1" | "prime256v1" | "p256" => 23,
        "secp384r1" | "p384" => 24,
        "secp521r1" | "p521" => 25,
        "secp256r1mlkem768" => 4587,
        "x25519mlkem768" => 4588,
        "secp384r1mlkem1024" => 4589,
        "mlkem512" => 0x0200,
        "mlkem768" => 0x0201,
        "mlkem1024" => 0x0202,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        assert_eq!(parse_group("29"), Some(29));
        assert_eq!(parse_group("0x11ec"), Some(4588));
        assert_eq!(parse_group("X25519MLKEM768"), Some(4588));
        assert_eq!(parse_group("prime256v1"), Some(23));
        assert_eq!(parse_group("secp384r1"), Some(24));
        assert_eq!(parse_group("x25519 (29)"), Some(29));
        assert_eq!(parse_group("-"), None);
        assert_eq!(parse_group("bogus"), None);
        assert_eq!(group_name(4588), "X25519MLKEM768");
        assert_eq!(group_name(30), "0x001e");
        assert_eq!(group_class(23), GroupClass::Classical);
        assert_eq!(group_class(24), GroupClass::Interim);
        assert_eq!(group_class(4589), GroupClass::Hybrid);
        // Pure ML-KEM, as OpenSSL and tshark write it.
        assert_eq!(parse_group("MLKEM768"), Some(0x0201));
        assert_eq!(parse_group("mlkem1024"), Some(0x0202));
        assert_eq!(parse_group("0x0200"), Some(0x0200));
        assert_eq!(parse_group("513"), Some(0x0201));
        assert_eq!(group_name(0x0201), "MLKEM768");
        for c in [0x0200, 0x0201, 0x0202] {
            assert_eq!(group_class(c), GroupClass::Hybrid);
        }
    }

    fn kx(kind: Kind) -> ScanRecord {
        let mut r = ScanRecord::new("t", kind, None);
        r.reachable = true;
        r.tls13 = if kind.tls_based() { Some(true) } else { None };
        r.hybrid = Some(true);
        r.x25519_open = Some(false);
        r.p256_open = Some(false);
        r.pq_intolerant = Some(false);
        r.key_grade = Some(Grade::Strong);
        r
    }

    #[test]
    fn unreachable_is_unknown() {
        let mut r = kx(Kind::Tls);
        r.reachable = false;
        assert_eq!(status(&r), Status::Unknown);
        assert_eq!(fix(&r), "Check the endpoint list and network access.");
        let mut j = ScanRecord::new("j", Kind::Jwks, None);
        j.key_grade = Some(Grade::Strong);
        assert_eq!(status(&j), Status::Unknown);
    }

    #[test]
    fn green_kx() {
        let r = kx(Kind::Tls);
        assert_eq!(status(&r), Status::Green);
        assert_eq!(fix(&r), "None.");
        let s = kx(Kind::Ssh);
        assert_eq!(status(&s), Status::Green);
    }

    #[test]
    fn red_when_not_hybrid() {
        let mut r = kx(Kind::Tls);
        r.hybrid = Some(false);
        assert_eq!(status(&r), Status::Red);
        assert!(fix(&r).starts_with("Enable X25519MLKEM768"));
        r.kind = Kind::Postgres;
        assert!(fix(&r).starts_with("Upgrade to PostgreSQL 18"));
        r.kind = Kind::Mysql;
        assert!(fix(&r).starts_with("Move to a MySQL build"));
        r.kind = Kind::Smtp;
        assert!(fix(&r).starts_with("Enable X25519MLKEM768"));
        r.kind = Kind::Ssh;
        r.tls13 = None;
        assert!(fix(&r).starts_with("Update OpenSSH"));
    }

    #[test]
    fn red_when_pq_intolerant_even_if_hybrid() {
        let mut r = kx(Kind::Tls);
        r.pq_intolerant = Some(true);
        assert_eq!(status(&r), Status::Red);
        assert!(fix(&r).starts_with("Urgent"));
    }

    #[test]
    fn accepts_classical_gate() {
        let mut r = kx(Kind::Tls);
        assert!(!accepts_classical(&r), "hybrid only");
        r.x25519_open = Some(true);
        assert!(accepts_classical(&r));
        r.x25519_open = Some(false);
        r.p256_open = Some(true);
        assert!(accepts_classical(&r));
        r.p256_open = Some(false);
        r.hybrid = Some(false);
        assert!(accepts_classical(&r));
        r.reachable = false;
        assert!(!accepts_classical(&r), "unreachable is not evidence either way");
        let mut j = kx(Kind::Jwks);
        j.hybrid = None;
        assert!(!accepts_classical(&j), "no key exchange");
    }

    #[test]
    fn amber_cases() {
        let mut r = kx(Kind::Tls);
        r.x25519_open = Some(true);
        assert_eq!(status(&r), Status::Amber);
        assert!(fix(&r).starts_with("Remove the X25519"));

        let mut r = kx(Kind::Tls);
        r.key_grade = Some(Grade::Weak);
        assert_eq!(status(&r), Status::Amber);
        assert!(fix(&r).starts_with("Re-key"));

        let mut r = kx(Kind::Tls);
        r.tls13 = Some(false);
        assert_eq!(status(&r), Status::Amber);
        assert!(fix(&r).starts_with("Upgrade to TLS 1.3"));
    }

    #[test]
    fn support_without_selection_is_red() {
        // Supports X25519MLKEM768, but picks X25519 for a client that offers both.
        let mut r = kx(Kind::Tls);
        r.x25519_open = Some(true);
        r.default_group = Some("X25519".into());
        assert!(selects_classical(&r));
        assert!(!negotiates_hybrid(&r));
        assert_eq!(status(&r), Status::Red);
        assert!(fix(&r).starts_with("Clients that offer X25519MLKEM768"), "{}", fix(&r));
        assert!(accepts_classical(&r));
        assert_eq!(coverage(&[r.clone()]), Some(0.0));

        // P-384 is classical too.
        r.default_group = Some("P-384".into());
        assert!(selects_classical(&r));

        // It still counts when X25519 and P-256 alone are refused.
        r.x25519_open = Some(false);
        r.default_group = Some("X25519".into());
        assert!(accepts_classical(&r), "a hybrid-and-classical client still got classical");

        // Selecting hybrid is fine; the classical groups left open keep it amber.
        r.x25519_open = Some(true);
        r.default_group = Some("X25519MLKEM768".into());
        assert!(!selects_classical(&r));
        assert_eq!(status(&r), Status::Amber);

        // A PQ-intolerant record's default_group came from a classical-only probe: the urgent fix wins.
        r.pq_intolerant = Some(true);
        r.default_group = Some("X25519".into());
        assert!(!selects_classical(&r));
        assert!(fix(&r).starts_with("Urgent"));

        // SSH: the client's order decides, and its names aren't TLS groups.
        let mut s = kx(Kind::Ssh);
        s.default_group = Some("curve25519-sha256".into());
        assert!(!selects_classical(&s));

        // Old scan files: no default group, no claim.
        let mut o = kx(Kind::Tls);
        o.default_group = None;
        assert!(!selects_classical(&o));
    }

    #[test]
    fn tls13_rule_precedes_kind_rules() {
        let mut r = kx(Kind::Postgres);
        r.hybrid = Some(false);
        r.tls13 = Some(false);
        assert!(fix(&r).starts_with("Upgrade to TLS 1.3"));
    }

    #[test]
    fn key_only_kinds() {
        let mut r = ScanRecord::new("k", Kind::Jwks, None);
        r.reachable = true;
        r.key_grade = Some(Grade::Weak);
        assert_eq!(status(&r), Status::Red);
        assert!(fix(&r).starts_with("Re-key"));
        r.key_grade = Some(Grade::Interim);
        assert_eq!(status(&r), Status::Amber);
        r.key_grade = Some(Grade::Strong);
        assert_eq!(status(&r), Status::Green);
        assert_eq!(fix(&r), "None.");
        r.key_grade = None;
        assert_eq!(status(&r), Status::Unknown);
    }

    #[test]
    fn dnssec_fix_is_specific() {
        let mut r = ScanRecord::new("dnssec:example.com", Kind::Dnssec, None);
        r.reachable = true;
        for g in [Grade::Weak, Grade::Interim] {
            r.key_grade = Some(g);
            assert!(fix(&r).starts_with("No harvest-now risk"));
        }
        r.key_grade = Some(Grade::Strong);
        assert_eq!(status(&r), Status::Green);
        assert_eq!(fix(&r), "None.");
    }

    #[test]
    fn coverage_counts_reachable_kx_only() {
        let a = kx(Kind::Tls);
        let mut b = kx(Kind::Tls);
        b.hybrid = Some(false);
        let mut c = kx(Kind::Tls);
        c.reachable = false;
        let mut d = ScanRecord::new("j", Kind::Jwks, None);
        d.reachable = true;
        assert_eq!(coverage(&[a, b, c, d]), Some(50.0));
        assert_eq!(coverage(&[]), None);
    }

    #[test]
    fn serde_names() {
        let r = ScanRecord::new("k8s:ns/n", Kind::K8sSecret, None).finish();
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["kind"], "k8s_secret");
        assert_eq!(v["status"], "unknown");
        assert!(v["tls13"].is_null());
    }
}
