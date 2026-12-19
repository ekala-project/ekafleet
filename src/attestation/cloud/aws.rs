//! AWS EC2 instance identity documents.
//!
//! The node reads `/latest/dynamic/instance-identity/rsa2048` over IMDSv2:
//! a PKCS #7 `SignedData` whose content is the instance identity document
//! (JSON), signed with SHA-256 by the region's RSA-2048 key. The signer is
//! looked up by issuer and serial number among the trusted region
//! certificates (bundled from AWS's documentation, or replaced by
//! `--aws-identity-certs`); certificates carried in the document are
//! ignored.

use serde::Deserialize;

use super::{CloudClaims, CloudError, CloudProvider, MAX_SKEW_SECS};
use crate::attestation::cms;

const PROVIDER: CloudProvider = CloudProvider::Aws;

/// The bundled region certificates.
const BUNDLED: &str = include_str!("roots/aws-rsa2048.pem");

/// Upper bound on an accepted document.
const MAX_DOCUMENT: usize = 16 * 1024;

pub struct Verifier {
    /// Trusted region certificates (DER).
    certs: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    account_id: String,
    instance_id: String,
    region: String,
    #[serde(default)]
    availability_zone: Option<String>,
    pending_time: String,
}

/// The PKCS7 DER of a document sent as DER, as the base64 IMDS returns,
/// or PEM-armored.
fn der_document(document: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    if document.first() == Some(&0x30) {
        return Some(document.to_vec());
    }
    let text = std::str::from_utf8(document).ok()?;
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.split_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

impl Verifier {
    pub fn bundled() -> Self {
        Self::from_pem(BUNDLED.as_bytes()).expect("the bundled AWS certificates parse")
    }

    pub fn from_pem(pem: &[u8]) -> Result<Self, CloudError> {
        let certs = super::pem_certificates(pem)?;
        for cert in &certs {
            x509_parser::parse_x509_certificate(cert)
                .map_err(|e| CloudError::Config(format!("invalid AWS certificate: {e}")))?;
        }
        Ok(Self { certs })
    }

    /// Verify a DER PKCS #7 identity document at `now`.
    pub fn verify(&self, pkcs7: &[u8], now: u64) -> Result<CloudClaims, CloudError> {
        let malformed = |reason: String| CloudError::Malformed {
            provider: PROVIDER,
            reason,
        };
        if pkcs7.len() > MAX_DOCUMENT {
            return Err(malformed("document too large".into()));
        }
        let pkcs7 =
            der_document(pkcs7).ok_or_else(|| malformed("not PKCS7 DER or base64".into()))?;
        let signed = cms::parse(&pkcs7).map_err(|e| malformed(e.to_string()))?;
        let cert = self
            .certs
            .iter()
            .find(|cert| signed.signer_for(cert).is_ok())
            .ok_or_else(|| CloudError::Untrusted {
                provider: PROVIDER,
                reason: "no trusted region certificate matches the signer".into(),
            })?;
        signed
            .verify_signed_by(cert)
            .map_err(|e| CloudError::Signature {
                provider: PROVIDER,
                reason: e.to_string(),
            })?;
        let document: Document =
            serde_json::from_slice(&signed.content).map_err(|e| malformed(e.to_string()))?;
        let launched_at = parse_time(&document.pending_time)
            .ok_or_else(|| malformed(format!("invalid pendingTime '{}'", document.pending_time)))?;
        if launched_at > now + MAX_SKEW_SECS {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "pendingTime is in the future".into(),
            });
        }
        Ok(CloudClaims {
            provider: PROVIDER,
            instance_id: document.instance_id,
            account: Some(document.account_id),
            region: Some(document.region),
            zone: document.availability_zone,
            launched_at: Some(launched_at),
        })
    }
}

/// `2016-11-19T16:32:11Z` as Unix seconds.
fn parse_time(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| text.get(range)?.parse::<u32>().ok();
    super::epoch(
        num(0..4)? as i32,
        num(5..7)? as u8,
        num(8..10)? as u8,
        num(11..13)? as u8,
        num(14..16)? as u8,
        num(17..19)? as u8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::testing::{Signer, aws_document};

    const NOW: u64 = 1_800_000_000;

    fn verifier(signer: &Signer) -> Verifier {
        Verifier::from_pem(signer.cert_pem().as_bytes()).unwrap()
    }

    #[test]
    fn a_signed_document_yields_its_claims() {
        let region = Signer::self_signed("Amazon Web Services LLC");
        let doc = region.sign(
            &aws_document("i-0abc", "123456789012", NOW - 60),
            true,
            false,
        );
        let claims = verifier(&region).verify(&doc, NOW).unwrap();
        assert_eq!(claims.instance_id, "i-0abc");
        assert_eq!(claims.account.as_deref(), Some("123456789012"));
        assert_eq!(claims.region.as_deref(), Some("us-east-1"));
        assert_eq!(claims.zone.as_deref(), Some("us-east-1a"));
        assert_eq!(claims.launched_at, Some(NOW - 60));
    }

    #[test]
    fn documents_arrive_as_der_base64_or_pem() {
        use base64::Engine;
        let region = Signer::self_signed("Amazon Web Services LLC");
        let doc = region.sign(&aws_document("i-0abc", "1", NOW), true, false);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&doc);
        // IMDS wraps its base64 at 64 columns.
        let wrapped: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let imds = wrapped.join("\n");
        let pem = format!("-----BEGIN PKCS7-----\n{imds}\n-----END PKCS7-----\n");
        for form in [doc.clone(), imds.into_bytes(), pem.into_bytes()] {
            let claims = verifier(&region).verify(&form, NOW).unwrap();
            assert_eq!(claims.instance_id, "i-0abc");
        }
        assert!(matches!(
            verifier(&region).verify(b"not base64!", NOW),
            Err(CloudError::Malformed { .. })
        ));
    }

    #[test]
    fn untrusted_or_tampered_documents_are_refused() {
        let region = Signer::self_signed("Amazon Web Services LLC");
        let impostor = Signer::self_signed("Amazon Web Services LLC");
        let doc = impostor.sign(&aws_document("i-0abc", "1", NOW), true, false);
        assert!(matches!(
            verifier(&region).verify(&doc, NOW),
            Err(CloudError::Untrusted { .. })
        ));

        let doc = region.sign(&aws_document("i-0abc", "1", NOW), true, false);
        let mut tampered = doc.clone();
        let at = tampered.windows(6).position(|w| w == b"i-0abc").unwrap();
        tampered[at + 5] = b'd';
        assert!(matches!(
            verifier(&region).verify(&tampered, NOW),
            Err(CloudError::Signature { .. })
        ));
    }

    #[test]
    fn documents_from_the_future_are_refused() {
        let region = Signer::self_signed("Amazon Web Services LLC");
        let doc = region.sign(
            &aws_document("i-0abc", "1", NOW + MAX_SKEW_SECS + 10),
            true,
            false,
        );
        assert!(matches!(
            verifier(&region).verify(&doc, NOW),
            Err(CloudError::Stale { .. })
        ));
    }

    #[test]
    fn the_bundled_region_certificates_load() {
        let bundled = Verifier::bundled();
        assert!(bundled.certs.len() >= 30);
        assert!(Verifier::from_pem(b"not pem").is_err());
        assert_eq!(parse_time("2016-11-19T16:32:11Z"), Some(1_479_573_131));
        assert_eq!(parse_time("2016-11-19 16:32:11"), None);
    }
}
