use sha2::{Digest, Sha256};
use x509_cert::der::Decode;

/// Summary details of an untrusted server TLS certificate presented to the user.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub host: String,
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    pub valid_from: String,
    pub valid_to: String,
    pub sha256_fingerprint: String,
    pub validation_error: String,
}

/// User decision on an untrusted server TLS certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertDecision {
    TrustOnce,
    TrustForever,
    Reject,
}

/// Format raw DER bytes as uppercase colon-separated SHA-256 hex fingerprint.
#[must_use]
pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Extract human-readable certificate fields from a DER-encoded X.509 certificate.
#[must_use]
pub fn parse_cert_info(der: &[u8], host: &str, port: u16, validation_error: &str) -> CertInfo {
    let fingerprint = sha256_fingerprint_hex(der);
    match x509_cert::Certificate::from_der(der) {
        Ok(cert) => {
            let tbs = cert.tbs_certificate();
            CertInfo {
                host: host.to_owned(),
                port,
                subject: tbs.subject().to_string(),
                issuer: tbs.issuer().to_string(),
                valid_from: tbs.validity().not_before.to_string(),
                valid_to: tbs.validity().not_after.to_string(),
                sha256_fingerprint: fingerprint,
                validation_error: validation_error.to_owned(),
            }
        }
        Err(_) => CertInfo {
            host: host.to_owned(),
            port,
            subject: "<unparseable X.509 certificate>".to_owned(),
            issuer: "<unknown>".to_owned(),
            valid_from: "<unknown>".to_owned(),
            valid_to: "<unknown>".to_owned(),
            sha256_fingerprint: fingerprint,
            validation_error: validation_error.to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_colon_separated_sha256() {
        let fp = sha256_fingerprint_hex(b"hello-cert");
        assert_eq!(fp.split(':').count(), 32);
        assert!(fp.chars().all(|c| c == ':' || c.is_ascii_hexdigit()));
    }
}
