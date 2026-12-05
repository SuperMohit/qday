//! Key grading: one table for every key qday sees. Owned by WP1.

use anyhow::{Context, Result, anyhow};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::model::Grade;

/// A key's display label and its grade.
pub type Graded = (String, Grade);

pub const OID_EC: &str = "1.2.840.10045.2.1";
pub const OID_P256: &str = "1.2.840.10045.3.1.7";
pub const OID_P384: &str = "1.3.132.0.34";
pub const OID_P521: &str = "1.3.132.0.35";
pub const OID_ED25519: &str = "1.3.101.112";
const OID_MLDSA: [(&str, &str); 3] = [
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
];

pub fn grade_rsa_bits(bits: usize) -> Graded {
    let g = if bits < 2048 {
        Grade::Weak
    } else if bits < 3072 {
        Grade::Interim
    } else {
        Grade::Strong
    };
    (format!("RSA {bits}"), g)
}

/// Worst grade across a target's keys.
pub fn worst<'a>(grades: impl IntoIterator<Item = &'a Grade>) -> Option<Grade> {
    grades.into_iter().copied().min()
}

/// Grade a SubjectPublicKeyInfo.
pub fn grade_spki(spki: &SubjectPublicKeyInfo<'_>) -> Graded {
    let alg = spki.algorithm.algorithm.to_id_string();
    if let Some((_, name)) = OID_MLDSA.iter().find(|(o, _)| *o == alg) {
        return (name.to_string(), Grade::Strong);
    }
    match alg.as_str() {
        OID_ED25519 => return ("Ed25519".into(), Grade::Weak),
        OID_EC => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            return match curve.as_str() {
                OID_P256 => ("ECDSA P-256".into(), Grade::Weak),
                OID_P384 => ("ECDSA P-384".into(), Grade::Strong),
                OID_P521 => ("ECDSA P-521".into(), Grade::Strong),
                other => (format!("ECDSA {other}"), Grade::Weak),
            };
        }
        _ => {}
    }
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => grade_rsa_bits(rsa.key_size()),
        _ => (format!("unknown key {alg}"), Grade::Weak),
    }
}

/// Grade the key in a DER certificate.
pub fn grade_cert_der(der: &[u8]) -> Result<Graded> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| anyhow!("parse certificate: {e}"))?;
    Ok(grade_spki(cert.public_key()))
}

/// Grade the first certificate in a PEM bundle.
pub fn grade_cert_pem(pem: &[u8]) -> Result<Graded> {
    for item in Pem::iter_from_buffer(pem) {
        let item = item.map_err(|e| anyhow!("read PEM: {e}"))?;
        if item.label == "CERTIFICATE" {
            return grade_cert_der(&item.contents);
        }
    }
    Err(anyhow!("no CERTIFICATE block in PEM"))
}

/// Grade a DER SubjectPublicKeyInfo (DKIM p=).
pub fn grade_spki_der(der: &[u8]) -> Result<Graded> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|e| anyhow!("parse public key: {e}"))?;
    Ok(grade_spki(&spki))
}

/// Grade one JWK from kty, crv, alg and, for RSA, the modulus size in bits.
pub fn grade_jwk(kty: &str, crv: Option<&str>, alg: Option<&str>, rsa_bits: Option<usize>) -> Graded {
    let alg_note = |label: String| match alg {
        Some(a) => format!("{label} ({a})"),
        None => label,
    };
    match (kty, crv, alg) {
        ("RSA", _, _) => match rsa_bits {
            Some(b) => {
                let (l, g) = grade_rsa_bits(b);
                (alg_note(l), g)
            }
            None => (alg_note("RSA ?".into()), Grade::Weak),
        },
        ("EC", Some("P-256"), _) | (_, _, Some("ES256")) => (alg_note("ECDSA P-256".into()), Grade::Weak),
        ("EC", Some("P-384"), _) | (_, _, Some("ES384")) => (alg_note("ECDSA P-384".into()), Grade::Strong),
        ("EC", Some("P-521"), _) | (_, _, Some("ES512")) => (alg_note("ECDSA P-521".into()), Grade::Strong),
        ("OKP", Some("Ed25519"), _) => (alg_note("Ed25519".into()), Grade::Weak),
        (_, _, Some(a)) if a.to_ascii_uppercase().starts_with("ML-DSA") => (a.to_string(), Grade::Strong),
        _ => {
            let raw = [Some(kty), crv, alg].into_iter().flatten().collect::<Vec<_>>().join(" ");
            (raw, Grade::Weak)
        }
    }
}

/// Grade an SSH host key algorithm name.
pub fn grade_ssh_hostkey(name: &str) -> Graded {
    let base = name.trim_end_matches("-cert-v01@openssh.com");
    let g = if base.contains("mldsa") || base.contains("ml-dsa") {
        Grade::Strong
    } else {
        match base {
            "ssh-ed25519" | "ecdsa-sha2-nistp256" => Grade::Weak,
            "rsa-sha2-256" | "rsa-sha2-512" => Grade::Interim,
            "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => Grade::Strong,
            _ => Grade::Weak,
        }
    };
    (name.to_string(), g)
}

/// Grade a DNSSEC algorithm number.
pub fn grade_dnssec_alg(alg: u8) -> Graded {
    let (name, g) = match alg {
        5 => ("RSASHA1", Grade::Weak),
        7 => ("RSASHA1-NSEC3-SHA1", Grade::Weak),
        8 => ("RSASHA256", Grade::Interim),
        10 => ("RSASHA512", Grade::Interim),
        13 => ("ECDSAP256SHA256", Grade::Weak),
        // Capped at interim: a post-quantum DNSSEC algorithm (18) now exists.
        14 => ("ECDSAP384SHA384", Grade::Interim),
        15 => ("ED25519", Grade::Weak),
        16 => ("ED448", Grade::Interim),
        18 => ("MLDSA44", Grade::Strong),
        _ => return (format!("DNSSEC algorithm {alg}"), Grade::Weak),
    };
    (format!("DNSSEC {alg} {name}"), g)
}

/// Grade a DKIM key from its k= and p= tags.
pub fn grade_dkim(k: &str, p_der: &[u8]) -> Result<Graded> {
    match k.to_ascii_lowercase().as_str() {
        "rsa" => {
            let (label, g) = grade_spki_der(p_der).context("DKIM p= is not a SubjectPublicKeyInfo")?;
            Ok((format!("DKIM {label}"), g))
        }
        "ed25519" => Ok(("DKIM Ed25519".into(), Grade::Weak)),
        other => Ok((format!("DKIM k={other}"), Grade::Weak)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with openssl; see tests/data.
    pub const P256_CERT_PEM: &str = include_str!("../tests/data/p256.crt");
    pub const P384_CERT_PEM: &str = include_str!("../tests/data/p384.crt");
    pub const RSA2048_SPKI_B64: &str = include_str!("../tests/data/rsa2048.spki.b64");

    #[test]
    fn rsa_sizes() {
        assert_eq!(grade_rsa_bits(1024).1, Grade::Weak);
        assert_eq!(grade_rsa_bits(2048).1, Grade::Interim);
        assert_eq!(grade_rsa_bits(3071).1, Grade::Interim);
        assert_eq!(grade_rsa_bits(3072).1, Grade::Strong);
        assert_eq!(grade_rsa_bits(4096).0, "RSA 4096");
    }

    #[test]
    fn certificates() {
        assert_eq!(grade_cert_pem(P256_CERT_PEM.as_bytes()).unwrap(), ("ECDSA P-256".into(), Grade::Weak));
        assert_eq!(grade_cert_pem(P384_CERT_PEM.as_bytes()).unwrap(), ("ECDSA P-384".into(), Grade::Strong));
        assert!(grade_cert_pem(b"nope").is_err());
    }

    #[test]
    fn dkim_rsa() {
        use base64::Engine;
        let b64: String = RSA2048_SPKI_B64.split_whitespace().collect();
        let der = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert_eq!(grade_dkim("rsa", &der).unwrap(), ("DKIM RSA 2048".into(), Grade::Interim));
        assert_eq!(grade_dkim("ed25519", &[]).unwrap().1, Grade::Weak);
    }

    #[test]
    fn jwks() {
        assert_eq!(grade_jwk("EC", Some("P-256"), Some("ES256"), None), ("ECDSA P-256 (ES256)".into(), Grade::Weak));
        assert_eq!(grade_jwk("EC", Some("P-384"), None, None).1, Grade::Strong);
        assert_eq!(grade_jwk("OKP", Some("Ed25519"), Some("EdDSA"), None).1, Grade::Weak);
        assert_eq!(grade_jwk("RSA", None, Some("RS256"), Some(2048)), ("RSA 2048 (RS256)".into(), Grade::Interim));
        assert_eq!(grade_jwk("RSA", None, None, Some(4096)).1, Grade::Strong);
        assert_eq!(grade_jwk("AKP", None, Some("ML-DSA-65"), None).1, Grade::Strong);
        assert_eq!(grade_jwk("oct", None, Some("HS256"), None), ("oct HS256".into(), Grade::Weak));
    }

    #[test]
    fn ssh() {
        assert_eq!(grade_ssh_hostkey("ssh-ed25519").1, Grade::Weak);
        assert_eq!(grade_ssh_hostkey("ecdsa-sha2-nistp256").1, Grade::Weak);
        assert_eq!(grade_ssh_hostkey("rsa-sha2-512").1, Grade::Interim);
        assert_eq!(grade_ssh_hostkey("ecdsa-sha2-nistp384").1, Grade::Strong);
        assert_eq!(grade_ssh_hostkey("ssh-mldsa65@openssh.com").1, Grade::Strong);
        assert_eq!(grade_ssh_hostkey("ssh-rsa").1, Grade::Weak);
        assert_eq!(grade_ssh_hostkey("ssh-ed25519-cert-v01@openssh.com").1, Grade::Weak);
    }

    #[test]
    fn dnssec() {
        assert_eq!(grade_dnssec_alg(5).1, Grade::Weak);
        assert_eq!(grade_dnssec_alg(8).1, Grade::Interim);
        assert_eq!(grade_dnssec_alg(13).1, Grade::Weak);
        assert_eq!(grade_dnssec_alg(14).1, Grade::Interim);
        assert_eq!(grade_dnssec_alg(15).1, Grade::Weak);
        assert_eq!(grade_dnssec_alg(16).1, Grade::Interim);
        assert_eq!(grade_dnssec_alg(18), ("DNSSEC 18 MLDSA44".into(), Grade::Strong));
        assert_eq!(grade_dnssec_alg(99), ("DNSSEC algorithm 99".into(), Grade::Weak));
    }

    #[test]
    fn worst_grade() {
        assert_eq!(worst(&[Grade::Strong, Grade::Interim]), Some(Grade::Interim));
        assert_eq!(worst(&[]), None);
    }
}
