//! A support check for ML-KEM groups rustls can't negotiate.
//!
//! Sends a TLS 1.3 ClientHello that lists the groups in supported_groups but sends
//! no key share. A server that supports one of them must answer with a
//! HelloRetryRequest naming the group it wants (RFC 8446, 4.1.4). qday reads that
//! group and closes the connection. No key exchange runs, so this shows that the
//! server supports the group. It does not show which group the server picks when a
//! client also offers classical groups.

use std::io::{Read, Write};
use std::net::IpAddr;

use anyhow::{Result, bail};
use rustls::crypto::aws_lc_rs;

use crate::target::Connector;

/// The ML-KEM groups rustls has no implementation of: SecP384r1MLKEM1024 and MLKEM512.
pub const GROUPS: &[u16] = &[0x11ed, 0x0200];

/// Ask the server which of `groups` it supports. `Ok(Some(code))` is the group the
/// server's HelloRetryRequest selected; `Ok(None)` means the server refused or
/// selected a group outside `groups`.
pub fn probe(connect: &Connector, sni: &str, groups: &[u16]) -> Result<Option<u16>> {
    let mut sock = connect()?;
    let mut random = [0u8; 64];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut random)
        .map_err(|_| anyhow::anyhow!("no random bytes"))?;
    sock.write_all(&client_hello(sni, groups, &random))?;
    let group = read_server_hello(&mut sock)?;
    Ok(group.filter(|g| groups.contains(g)))
}

fn u16be(v: usize) -> [u8; 2] {
    (v as u16).to_be_bytes()
}

fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend(u16be(data.len()));
    out.extend(data);
}

/// One TLS record holding a ClientHello. `random` gives the client random and the
/// legacy session id (64 bytes).
pub fn client_hello(sni: &str, groups: &[u16], random: &[u8; 64]) -> Vec<u8> {
    let mut exts = Vec::new();
    if sni.parse::<IpAddr>().is_err() {
        let name = sni.as_bytes();
        let mut d = Vec::new();
        d.extend(u16be(name.len() + 3));
        d.push(0); // host_name
        d.extend(u16be(name.len()));
        d.extend(name);
        ext(&mut exts, 0x0000, &d);
    }
    let mut d = u16be(groups.len() * 2).to_vec();
    for g in groups {
        d.extend(g.to_be_bytes());
    }
    ext(&mut exts, 0x000a, &d); // supported_groups
    const SIGS: &[u16] = &[0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];
    let mut d = u16be(SIGS.len() * 2).to_vec();
    for s in SIGS {
        d.extend(s.to_be_bytes());
    }
    ext(&mut exts, 0x000d, &d); // signature_algorithms
    ext(&mut exts, 0x002b, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
    ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    ext(&mut exts, 0x0033, &[0, 0]); // key_share: none, to draw a HelloRetryRequest

    let mut body = vec![0x03, 0x03];
    body.extend(&random[..32]);
    body.push(32);
    body.extend(&random[32..]);
    body.extend([0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend([1, 0]); // compression: null
    body.extend(u16be(exts.len()));
    body.extend(exts);

    let mut hs = vec![1]; // client_hello
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend(u16be(hs.len()));
    rec.extend(hs);
    rec
}

/// Read records until the first handshake message and return the group a
/// ServerHello or HelloRetryRequest named in its key_share. An alert gives None.
pub fn read_server_hello(r: &mut impl Read) -> Result<Option<u16>> {
    let mut hs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        r.read_exact(&mut hdr)?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut frag = vec![0u8; len];
        r.read_exact(&mut frag)?;
        match hdr[0] {
            0x15 => return Ok(None),
            0x16 => hs.extend(frag),
            0x14 => continue, // ChangeCipherSpec for middlebox compatibility
            t => bail!("unexpected TLS record type {t}"),
        }
        if hs.len() >= 4 {
            let mlen = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if hs.len() >= 4 + mlen {
                if hs[0] != 2 {
                    bail!("expected ServerHello, got handshake type {}", hs[0]);
                }
                return parse_server_hello(&hs[4..4 + mlen]);
            }
        }
    }
}

fn parse_server_hello(b: &[u8]) -> Result<Option<u16>> {
    let short = || anyhow::anyhow!("short ServerHello");
    let sid_len = *b.get(34).ok_or_else(short)? as usize;
    let mut i = 35 + sid_len + 3; // session id, cipher suite, compression
    let ext_len = u16::from_be_bytes([*b.get(i).ok_or_else(short)?, *b.get(i + 1).ok_or_else(short)?]) as usize;
    i += 2;
    let end = (i + ext_len).min(b.len());
    while i + 4 <= end {
        let kind = u16::from_be_bytes([b[i], b[i + 1]]);
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let data = b.get(i + 4..i + 4 + len).ok_or_else(short)?;
        if kind == 0x0033 && data.len() >= 2 {
            return Ok(Some(u16::from_be_bytes([data[0], data[1]])));
        }
        i += 4 + len;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256("HelloRetryRequest"): the ServerHello random that marks a HelloRetryRequest.
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
        0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    ];

    /// A HelloRetryRequest record selecting `group`, with a ChangeCipherSpec after it.
    fn hrr_record(group: u16) -> Vec<u8> {
        let mut exts = Vec::new();
        ext(&mut exts, 0x002b, &[0x03, 0x04]);
        ext(&mut exts, 0x0033, &group.to_be_bytes());
        let mut body = vec![0x03, 0x03];
        body.extend(HRR_RANDOM);
        body.push(0);
        body.extend([0x13, 0x01, 0]);
        body.extend(u16be(exts.len()));
        body.extend(exts);
        let mut hs = vec![2];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        assert_eq!(&hs[6..38], &HRR_RANDOM[..], "HelloRetryRequest random");
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec.extend([0x14, 0x03, 0x03, 0, 1, 1]);
        rec
    }

    #[test]
    fn reads_the_group_a_hello_retry_request_selects() {
        let rec = hrr_record(0x11ed);
        assert_eq!(read_server_hello(&mut rec.as_slice()).unwrap(), Some(0x11ed));
    }

    #[test]
    fn handshake_split_across_records() {
        let rec = hrr_record(0x0200);
        let hs = &rec[5..rec.len() - 6];
        let mut split = Vec::new();
        for part in [&hs[..10], &hs[10..]] {
            split.extend([0x16, 0x03, 0x03]);
            split.extend(u16be(part.len()));
            split.extend(part);
        }
        assert_eq!(read_server_hello(&mut split.as_slice()).unwrap(), Some(0x0200));
    }

    #[test]
    fn alert_means_unsupported() {
        let alert = [0x15, 0x03, 0x03, 0, 2, 2, 40];
        assert_eq!(read_server_hello(&mut alert.as_slice()).unwrap(), None);
    }

    #[test]
    fn client_hello_shape() {
        let r = [7u8; 64];
        let ch = client_hello("example.com", GROUPS, &r);
        assert_eq!(&ch[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([ch[3], ch[4]]) as usize, ch.len() - 5);
        assert_eq!(ch[5], 1, "client_hello");
        let w = |needle: &[u8]| ch.windows(needle.len()).any(|x| x == needle);
        assert!(w(b"example.com"));
        assert!(w(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xed, 0x02, 0x00]), "supported_groups");
        assert!(w(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x00]), "empty key_share");
        // No SNI for an address.
        let ch = client_hello("127.0.0.1", GROUPS, &r);
        assert!(!ch.windows(9).any(|x| x == b"127.0.0.1"));
    }
}
