//! Protocol preambles that run before TLS: postgres, mysql, smtp. Owned by WP2.
//!
//! Each preamble runs on a fresh TCP connection inside the connector closure,
//! then hands the socket to the TLS probe. qday stops after the handshake.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::model::Kind;
use crate::target::{NoTls, Target, connect_tcp};

/// A connector for `kind` that runs its preamble on every fresh connection.
pub fn connector(target: &Target, kind: Kind, timeout: Duration) -> impl Fn() -> Result<TcpStream> + '_ {
    move || {
        let mut s = connect_tcp(target.connect_host(), target.port, timeout)?;
        match kind {
            Kind::Postgres => postgres(&mut s)?,
            Kind::Mysql => mysql(&mut s)?,
            Kind::Smtp => smtp(&mut s)?,
            _ => {}
        }
        Ok(s)
    }
}

// ---------- postgres ----------

pub const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]; // 8, 80877103

pub fn postgres<S: Read + Write>(s: &mut S) -> Result<()> {
    s.write_all(&PG_SSL_REQUEST).context("send SSLRequest")?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b).context("read SSLRequest answer")?;
    match b[0] {
        b'S' => Ok(()),
        b'N' => Err(NoTls("no TLS").into()),
        b'E' => bail!("server sent an error to SSLRequest"),
        other => bail!("unexpected SSLRequest answer byte 0x{other:02x}"),
    }
}

// ---------- mysql ----------

pub const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;

/// Read one MySQL packet: 3-byte little-endian length, 1-byte sequence, payload.
pub fn read_mysql_packet<R: Read>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h).context("read MySQL packet header")?;
    let len = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
    if len > 64 * 1024 {
        bail!("MySQL handshake packet too large ({len} bytes)");
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).context("read MySQL packet payload")?;
    Ok((h[3], payload))
}

/// Capability flags from a protocol-10 server greeting.
pub fn mysql_greeting_caps(p: &[u8]) -> Result<u32> {
    match p.first() {
        Some(10) => {}
        Some(0xff) => bail!("MySQL server sent an error packet: {}", String::from_utf8_lossy(p.get(3..).unwrap_or(&[]))),
        Some(v) => bail!("unsupported MySQL protocol version {v}"),
        None => bail!("empty MySQL greeting"),
    }
    let nul = p[1..].iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated server version"))?;
    // version\0, connection id (4), auth data part 1 (8), filler (1), caps low (2)
    let i = 1 + nul + 1 + 4 + 8 + 1;
    let low = p.get(i..i + 2).ok_or_else(|| anyhow!("greeting too short"))?;
    let mut caps = u16::from_le_bytes([low[0], low[1]]) as u32;
    // charset (1), status (2), caps high (2)
    if let Some(high) = p.get(i + 5..i + 7) {
        caps |= (u16::from_le_bytes([high[0], high[1]]) as u32) << 16;
    }
    Ok(caps)
}

/// The 32-byte SSL request payload, framed with sequence 1.
pub fn mysql_ssl_request() -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..3].copy_from_slice(&[32, 0, 0]);
    out[3] = 1;
    let caps = CLIENT_SSL | CLIENT_PROTOCOL_41 | CLIENT_LONG_PASSWORD | CLIENT_SECURE_CONNECTION;
    out[4..8].copy_from_slice(&caps.to_le_bytes());
    out[8..12].copy_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    out[12] = 255; // utf8mb4_0900_ai_ci
    // 23 zero bytes follow.
    out
}

pub fn mysql<S: Read + Write>(s: &mut S) -> Result<()> {
    let (_, payload) = read_mysql_packet(s)?;
    let caps = mysql_greeting_caps(&payload)?;
    if caps & CLIENT_SSL == 0 {
        return Err(NoTls("no TLS").into());
    }
    s.write_all(&mysql_ssl_request()).context("send MySQL SSL request")?;
    Ok(())
}

// ---------- smtp ----------

/// Read one CRLF-terminated line a byte at a time, so nothing after it is consumed.
fn read_line<R: Read>(r: &mut R) -> Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b).context("read SMTP line")? == 0 {
            bail!("connection closed mid-line");
        }
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
        if line.len() > 4096 {
            bail!("SMTP line too long");
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Read a reply, including `NNN-` continuation lines. Returns the code and lines.
pub fn read_smtp_reply<R: Read>(r: &mut R) -> Result<(u16, Vec<String>)> {
    let mut lines = Vec::new();
    loop {
        let l = read_line(r)?;
        let code: u16 = l.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| anyhow!("bad SMTP reply {l:?}"))?;
        let more = l.as_bytes().get(3) == Some(&b'-');
        lines.push(l);
        if !more {
            return Ok((code, lines));
        }
        if lines.len() > 100 {
            bail!("SMTP reply too long");
        }
    }
}

pub fn ehlo_has_starttls(lines: &[String]) -> bool {
    lines.iter().any(|l| l.get(4..).is_some_and(|ext| ext.trim().eq_ignore_ascii_case("STARTTLS")))
}

pub fn smtp<S: Read + Write>(s: &mut S) -> Result<()> {
    let (code, _) = read_smtp_reply(s)?;
    if code != 220 {
        bail!("SMTP greeting {code}, expected 220");
    }
    s.write_all(b"EHLO qday.local\r\n")?;
    let (code, lines) = read_smtp_reply(s)?;
    if code != 250 {
        bail!("EHLO answered {code}");
    }
    if !ehlo_has_starttls(&lines) {
        return Err(NoTls("no STARTTLS").into());
    }
    s.write_all(b"STARTTLS\r\n")?;
    let (code, _) = read_smtp_reply(s)?;
    if code != 220 {
        bail!("STARTTLS answered {code}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A fake socket: reads from `input`, records writes.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Duplex {
        fn new(input: &[u8]) -> Self {
            Duplex { input: Cursor::new(input.to_vec()), written: Vec::new() }
        }
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pg_ssl_request_bytes() {
        assert_eq!(u32::from_be_bytes(PG_SSL_REQUEST[4..].try_into().unwrap()), 80877103);
        let mut d = Duplex::new(b"S");
        postgres(&mut d).unwrap();
        assert_eq!(d.written, PG_SSL_REQUEST);
        let e = postgres(&mut Duplex::new(b"N")).unwrap_err();
        assert!(e.downcast_ref::<NoTls>().is_some());
    }

    /// Greeting captured from mysql:8.4 (auth data replaced).
    fn greeting(caps_low: u16) -> Vec<u8> {
        let mut p = vec![10];
        p.extend_from_slice(b"8.4.3\0");
        p.extend_from_slice(&[0x0b, 0, 0, 0]); // connection id
        p.extend_from_slice(b"abcdefgh"); // auth data 1
        p.push(0); // filler
        p.extend_from_slice(&caps_low.to_le_bytes());
        p.push(255); // charset
        p.extend_from_slice(&[2, 0]); // status
        p.extend_from_slice(&[0xff, 0xdf]); // caps high
        p.push(21);
        p.extend_from_slice(&[0; 10]);
        p.extend_from_slice(b"ijklmnopqrst\0caching_sha2_password\0");
        let mut framed = vec![p.len() as u8, 0, 0, 0];
        framed.extend(p);
        framed
    }

    #[test]
    fn mysql_parse_and_request() {
        let g = greeting(0xffff);
        let (seq, payload) = read_mysql_packet(&mut Cursor::new(&g)).unwrap();
        assert_eq!(seq, 0);
        let caps = mysql_greeting_caps(&payload).unwrap();
        assert!(caps & CLIENT_SSL != 0);
        assert_eq!(caps >> 16, 0xdfff);

        let mut d = Duplex::new(&g);
        mysql(&mut d).unwrap();
        assert_eq!(d.written.len(), 36);
        assert_eq!(&d.written[..4], &[32, 0, 0, 1]);
        let sent = u32::from_le_bytes(d.written[4..8].try_into().unwrap());
        assert!(sent & CLIENT_SSL != 0 && sent & CLIENT_PROTOCOL_41 != 0);
        assert!(d.written[13..].iter().all(|&b| b == 0));

        let e = mysql(&mut Duplex::new(&greeting(!(CLIENT_SSL as u16)))).unwrap_err();
        assert!(e.downcast_ref::<NoTls>().is_some());
        assert!(mysql_greeting_caps(&[0xff, 0x15, 0x04, b'x']).is_err());
    }

    #[test]
    fn smtp_flow() {
        let server = b"220-mx.example ESMTP\r\n220 ready\r\n250-mx.example\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n220 2.0.0 go ahead\r\n";
        let mut d = Duplex::new(server);
        smtp(&mut d).unwrap();
        assert_eq!(d.written, b"EHLO qday.local\r\nSTARTTLS\r\n");
        // Nothing past the last reply was consumed.
        assert_eq!(d.input.position() as usize, server.len());

        let no_tls = b"220 hi\r\n250-mx\r\n250 SIZE 100\r\n";
        let e = smtp(&mut Duplex::new(no_tls)).unwrap_err();
        assert_eq!(e.downcast_ref::<NoTls>().map(|n| n.0), Some("no STARTTLS"));
    }
}
