//! JWT forgery SIMULATION: the signing side of a P-256 break. Owned by WP7.
//!
//! Your own staging private key stands in for a key an attacker would derive
//! from the public JWKS. Refuses to run without --staging.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use x509_parser::pem::Pem;

use crate::target::parse_url;
use crate::tls;

pub const FORGE_BANNER: &str = "SIMULATION: our own staging key stands in for a key derived from the public JWKS.";

const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn der_len(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(body.len()));
    v.extend_from_slice(body);
    v
}

/// Wrap a SEC1 ECPrivateKey for P-256 in a PKCS#8 PrivateKeyInfo.
fn sec1_p256_to_pkcs8(sec1: &[u8]) -> Vec<u8> {
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let alg = tlv(0x30, &[OID_EC_PUBLIC_KEY, OID_P256].concat());
    let body = [&[0x02, 0x01, 0x00][..], &alg, &tlv(0x04, sec1)].concat();
    tlv(0x30, &body)
}

/// Pick the algorithm that matches the key: ES256 for P-256, EdDSA for Ed25519.
pub fn key_for(pem: &[u8]) -> Result<(Algorithm, EncodingKey)> {
    let block = Pem::iter_from_buffer(pem)
        .filter_map(|p| p.ok())
        .find(|p| p.label.ends_with("PRIVATE KEY"))
        .ok_or_else(|| anyhow!("no PRIVATE KEY block in the key file"))?;
    if block.label == "ENCRYPTED PRIVATE KEY" {
        bail!("encrypted keys are not supported; use an unencrypted staging key");
    }
    let der = &block.contents;
    if contains(der, OID_ED25519) {
        return Ok((Algorithm::EdDSA, EncodingKey::from_ed_pem(pem).context("load Ed25519 key")?));
    }
    if contains(der, OID_P256) {
        // OpenSSL's default "EC PRIVATE KEY" is SEC1; jsonwebtoken wants PKCS#8.
        let key = if block.label == "EC PRIVATE KEY" {
            EncodingKey::from_ec_der(&sec1_p256_to_pkcs8(der))
        } else {
            EncodingKey::from_ec_pem(pem).context("load P-256 key")?
        };
        return Ok((Algorithm::ES256, key));
    }
    if contains(der, OID_P384) {
        bail!("this is a P-384 key; forge simulates the P-256 and Ed25519 break only");
    }
    bail!("unsupported key type ({}); forge needs a P-256 or Ed25519 private key", block.label)
}

pub fn load_claims(arg: &str) -> Result<serde_json::Value> {
    let text = if arg.trim_start().starts_with('{') {
        arg.to_string()
    } else {
        std::fs::read_to_string(arg).with_context(|| format!("read claims file {arg}"))?
    };
    let v: serde_json::Value = serde_json::from_str(&text).context("claims are not valid JSON")?;
    if !v.is_object() {
        bail!("claims must be a JSON object");
    }
    Ok(v)
}

pub fn sign(pem: &[u8], claims: &serde_json::Value) -> Result<(Algorithm, String)> {
    let (alg, key) = key_for(pem)?;
    let token = jsonwebtoken::encode(&Header::new(alg), claims, &key).context("sign token")?;
    Ok((alg, token))
}

pub fn run(staging: bool, key: &Path, claims: &str, url: Option<&str>, timeout: Duration) -> Result<()> {
    if !staging {
        bail!("forge runs only with --staging and your own staging signing key");
    }
    println!("{FORGE_BANNER}");
    let pem = std::fs::read(key).with_context(|| format!("read {}", key.display()))?;
    let claims = load_claims(claims)?;
    let (alg, token) = sign(&pem, &claims)?;
    println!("algorithm: {alg:?}");
    println!("{token}");
    if let Some(u) = url {
        let u = parse_url(u)?;
        let cfg = tls::probe_config(tls::default_groups(), tls::TLS13_AND_12)?;
        let auth = format!("Bearer {token}");
        let resp = tls::https_get(&u, &[("Authorization", &auth)], cfg, timeout)?;
        println!("API: {}", resp.status_line);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{DecodingKey, Validation};

    fn verify(token: &str, alg: Algorithm, key: DecodingKey) -> serde_json::Value {
        let mut v = Validation::new(alg);
        v.required_spec_claims.clear();
        v.validate_exp = false;
        jsonwebtoken::decode::<serde_json::Value>(token, &key, &v).unwrap().claims
    }

    #[test]
    fn p256_token_verifies_against_public_key() {
        let claims = load_claims(r#"{"sub":"demo-admin","role":"admin"}"#).unwrap();
        for pem in [include_str!("../tests/data/p256.key"), include_str!("../tests/data/p256.pk8.pem")] {
            let (alg, token) = sign(pem.as_bytes(), &claims).unwrap();
            assert_eq!(alg, Algorithm::ES256);
            let pubkey = DecodingKey::from_ec_pem(include_bytes!("../tests/data/p256.pub.pem")).unwrap();
            assert_eq!(verify(&token, alg, pubkey)["sub"], "demo-admin");
        }
    }

    #[test]
    fn ed25519_token_verifies() {
        let claims = load_claims(r#"{"sub":"x"}"#).unwrap();
        let (alg, token) = sign(include_bytes!("../tests/data/ed25519.pem"), &claims).unwrap();
        assert_eq!(alg, Algorithm::EdDSA);
        let pubkey = DecodingKey::from_ed_pem(include_bytes!("../tests/data/ed25519.pub.pem")).unwrap();
        assert_eq!(verify(&token, alg, pubkey)["sub"], "x");
    }

    #[test]
    fn guards() {
        let e = run(false, Path::new("x"), "{}", None, Duration::from_secs(1)).unwrap_err();
        assert!(e.to_string().contains("--staging"));
        assert!(load_claims("[1]").is_err());
        assert!(key_for(include_bytes!("../tests/data/p256.crt")).is_err());
    }
}
