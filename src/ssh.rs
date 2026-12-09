//! SSH KEXINIT reader. Owned by WP3.
//!
//! qday reads the server's algorithm offer without logging in: KEXINIT travels
//! in the clear before key exchange starts. The connection closes right after.

use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::keys;
use crate::model::{Kind, ScanRecord};
use crate::target::{Target, connect_tcp};

pub const CLIENT_BANNER: &[u8] = b"SSH-2.0-qday_0.1\r\n";
const SSH_MSG_KEXINIT: u8 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
}

/// Read lines until one starts with "SSH-". Returns that line without CRLF.
pub fn read_server_version<R: Read>(r: &mut R) -> Result<String> {
    for _ in 0..64 {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            if r.read(&mut b).context("read SSH banner")? == 0 {
                bail!("connection closed before SSH banner");
            }
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > 255 {
                bail!("SSH banner line too long");
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.starts_with(b"SSH-") {
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
    }
    bail!("no SSH- line in the first 64 lines")
}

/// Read one unencrypted binary packet and return its payload.
pub fn read_packet<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut h = [0u8; 5];
    r.read_exact(&mut h).context("read SSH packet header")?;
    let len = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize;
    let pad = h[4] as usize;
    if !(5..=256 * 1024).contains(&len) || pad + 1 > len {
        bail!("bad SSH packet length {len} (padding {pad})");
    }
    let mut rest = vec![0u8; len - 1];
    r.read_exact(&mut rest).context("read SSH packet body")?;
    rest.truncate(len - 1 - pad);
    Ok(rest)
}

fn name_list(p: &[u8], at: &mut usize) -> Result<Vec<String>> {
    let lb = p.get(*at..*at + 4).ok_or_else(|| anyhow!("KEXINIT truncated"))?;
    let n = u32::from_be_bytes(lb.try_into().unwrap()) as usize;
    *at += 4;
    let s = p.get(*at..*at + n).ok_or_else(|| anyhow!("KEXINIT name-list truncated"))?;
    *at += n;
    let s = std::str::from_utf8(s).context("KEXINIT name-list is not ASCII")?;
    Ok(s.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect())
}

/// Parse a KEXINIT payload: message byte, 16-byte cookie, then the first two name-lists.
pub fn parse_kexinit(p: &[u8]) -> Result<KexInit> {
    match p.first() {
        Some(&SSH_MSG_KEXINIT) => {}
        Some(m) => bail!("expected KEXINIT (20), got message {m}"),
        None => bail!("empty SSH packet"),
    }
    let mut at = 17;
    let kex = name_list(p, &mut at)?;
    let host_keys = name_list(p, &mut at)?;
    Ok(KexInit { kex, host_keys })
}

/// Fill a record from the server's offer.
pub fn record_from(target: &Target, kx: &KexInit) -> ScanRecord {
    let mut rec = ScanRecord::new(target.display(), Kind::Ssh, target.tag.clone());
    rec.reachable = true;
    let has = |names: &[&str]| kx.kex.iter().any(|k| names.contains(&k.as_str()));
    // ML-KEM hybrids from draft-ietf-sshm-mlkem-hybrid-kex; OpenSSH ships the first.
    const MLKEM: &[&str] = &["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"];
    const SNTRUP: &[&str] = &["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
    let mlkem = has(MLKEM);
    let sntrup = has(SNTRUP);
    rec.hybrid = Some(mlkem || sntrup);
    rec.hybrid_groups =
        kx.kex.iter().filter(|k| MLKEM.contains(&k.as_str()) || SNTRUP.contains(&k.as_str())).cloned().collect();
    rec.x25519_open = Some(has(&["curve25519-sha256", "curve25519-sha256@libssh.org"]));
    rec.p256_open = Some(has(&["ecdh-sha2-nistp256"]));
    rec.pq_intolerant = Some(false);
    rec.default_group = kx.kex.iter().find(|k| !k.starts_with("ext-info-") && !k.starts_with("kex-strict-")).cloned();

    let graded: Vec<_> = kx.host_keys.iter().map(|h| keys::grade_ssh_hostkey(h)).collect();
    rec.key_grade = keys::worst(graded.iter().map(|(_, g)| g));
    rec.keys = graded.into_iter().map(|(l, _)| l).collect();
    if sntrup {
        // A note, not a key: it is not graded.
        rec.keys.push("PQ non-NIST".into());
    }
    rec.finish()
}

pub fn scan(target: &Target, timeout: Duration) -> ScanRecord {
    match probe(target, timeout) {
        Ok(kx) => record_from(target, &kx),
        Err(e) => {
            let mut rec = ScanRecord::new(target.display(), Kind::Ssh, target.tag.clone());
            let msg = format!("{e:#}");
            // TCP worked but the server spoke something else: reachable, not hybrid.
            if !msg.starts_with("connect") && !msg.starts_with("resolve") {
                rec.reachable = true;
                rec.hybrid = Some(false);
            }
            rec.error = Some(msg);
            rec.finish()
        }
    }
}

fn probe(target: &Target, timeout: Duration) -> Result<KexInit> {
    let mut s = connect_tcp(target.connect_host(), target.port, timeout)?;
    s.write_all(CLIENT_BANNER).context("send SSH banner")?;
    let _server_version = read_server_version(&mut s)?;
    let payload = read_packet(&mut s)?;
    let kx = parse_kexinit(&payload)?;
    let _ = s.shutdown(std::net::Shutdown::Both);
    Ok(kx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Grade, Status};
    use std::io::Cursor;

    fn kexinit_packet(kex: &str, hk: &str) -> Vec<u8> {
        let mut p = vec![SSH_MSG_KEXINIT];
        p.extend_from_slice(&[7u8; 16]);
        for l in [kex, hk, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
            p.extend_from_slice(&(l.len() as u32).to_be_bytes());
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0, 0, 0, 0]);
        let pad = 8 - (p.len() + 5) % 8 + 4;
        let len = (p.len() + pad + 1) as u32;
        let mut out = len.to_be_bytes().to_vec();
        out.push(pad as u8);
        out.extend(p);
        out.extend(vec![0u8; pad]);
        out
    }

    const OPENSSH10_KEX: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,kex-strict-s-v00@openssh.com";
    const OPENSSH10_HK: &str = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519";

    fn target() -> Target {
        crate::target::parse_line("ssh://h:2222").unwrap().unwrap()
    }

    #[test]
    fn banner_skips_preamble_lines() {
        let mut c = Cursor::new(b"hello\r\nSSH-2.0-OpenSSH_10.0\r\nrest".to_vec());
        assert_eq!(read_server_version(&mut c).unwrap(), "SSH-2.0-OpenSSH_10.0");
    }

    #[test]
    fn parses_kexinit_packet() {
        let pkt = kexinit_packet(OPENSSH10_KEX, OPENSSH10_HK);
        let payload = read_packet(&mut Cursor::new(pkt)).unwrap();
        let kx = parse_kexinit(&payload).unwrap();
        assert_eq!(kx.kex[0], "mlkem768x25519-sha256");
        assert_eq!(kx.host_keys, vec!["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]);
        assert!(parse_kexinit(&[21]).is_err());
        assert!(parse_kexinit(&[20, 1, 2]).is_err());
    }

    #[test]
    fn openssh10_default_is_amber() {
        let payload = read_packet(&mut Cursor::new(kexinit_packet(OPENSSH10_KEX, OPENSSH10_HK))).unwrap();
        let rec = record_from(&target(), &parse_kexinit(&payload).unwrap());
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.x25519_open, Some(true));
        assert_eq!(rec.p256_open, Some(true));
        assert_eq!(rec.tls13, None);
        assert_eq!(rec.key_grade, Some(Grade::Weak));
        assert_eq!(rec.keys.last().map(String::as_str), Some("PQ non-NIST"));
        assert_eq!(rec.default_group.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(rec.hybrid_groups[0], "mlkem768x25519-sha256");
        assert!(rec.hybrid_groups.iter().any(|g| g.starts_with("sntrup761x25519-sha512")));
        assert_eq!(rec.status, Status::Amber);
    }

    #[test]
    fn classical_only_is_red() {
        let kx = KexInit { kex: vec!["curve25519-sha256".into()], host_keys: vec!["ssh-ed25519".into()] };
        let rec = record_from(&target(), &kx);
        assert_eq!(rec.status, Status::Red);
        assert!(rec.fix.starts_with("Update OpenSSH"));
    }

    #[test]
    fn sntrup_only_is_not_listed_as_mlkem() {
        // OpenSSH 9.x: post-quantum, but no ML-KEM.
        let kx = KexInit {
            kex: vec!["sntrup761x25519-sha512@openssh.com".into(), "curve25519-sha256".into()],
            host_keys: vec!["ssh-ed25519".into()],
        };
        let rec = record_from(&target(), &kx);
        assert_eq!(rec.hybrid, Some(true));
        assert_eq!(rec.hybrid_groups, vec!["sntrup761x25519-sha512@openssh.com".to_string()]);
    }

    #[test]
    fn hardened_is_green() {
        let kx = KexInit { kex: vec!["mlkem768x25519-sha256".into()], host_keys: vec!["ecdsa-sha2-nistp384".into()] };
        assert_eq!(record_from(&target(), &kx).status, Status::Green);
    }
}
