//! One demo request whose session keys go to SSLKEYLOGFILE, so decrypt can play
//! the attacker later. Owned by WP6.
//!
//! Sends only the fake token and fake customer below.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::target::parse_url;
use crate::tls;

pub const FAKE_TOKEN: &str = "Bearer FAKE-DEMO-TOKEN-1234";
pub const FAKE_CUSTOMER: &str = "Asha Demo, asha.demo@example.com";

pub fn run(url: &str, timeout: Duration) -> Result<()> {
    let keylog = std::env::var_os("SSLKEYLOGFILE").filter(|v| !v.is_empty());
    let Some(keylog) = keylog else {
        bail!("SSLKEYLOGFILE is not set. Run: SSLKEYLOGFILE=data/keys.log qday send --url {url}");
    };
    let url = parse_url(url)?;
    if url.scheme != "https" {
        bail!("send needs an https:// URL");
    }

    // The default probe's groups, hybrid first; TLS 1.3 and 1.2; no ALPN.
    let mut cfg = tls::probe_config(tls::default_groups(), tls::TLS13_AND_12)?;
    cfg.key_log = Arc::new(rustls::KeyLogFile::new());

    let resp = tls::https_get(&url, &[("Authorization", FAKE_TOKEN), ("X-Demo-Customer", FAKE_CUSTOMER)], cfg, timeout)?;
    println!("{}", resp.status_line);
    println!("negotiated group: {}", resp.group.as_deref().unwrap_or("unknown"));
    eprintln!("session keys appended to {}", keylog.to_string_lossy());
    Ok(())
}
