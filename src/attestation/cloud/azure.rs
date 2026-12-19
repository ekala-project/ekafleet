//! Azure IMDS attested data.
//!
//! The node reads `/metadata/attested/document?nonce=<nonce>` from IMDS:
//! JSON whose `signature` is a base64 PKCS #7 `SignedData`, signed by a
//! `metadata.azure.com` TLS certificate (included in the document) over
//! JSON naming the VM (`vmId`), its subscription, the nonce and a
//! timestamp. The nonce is the one the server handed out for this join.
//!
//! The signing certificate must chain to a trusted root: the bundled
//! DigiCert and Microsoft roots and Microsoft's Azure issuing CAs, or the
//! PEM file given with `--azure-identity-ca`. Issuing CAs that are not
//! bundled are fetched from the certificate's AIA URL, only from
//! Microsoft and DigiCert hosts, and must still chain to a trusted root.

use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;
use tokio::sync::Mutex;

use super::{CloudClaims, CloudError, CloudProvider, MAX_AGE_SECS, MAX_SKEW_SECS};
use crate::attestation::cms;

const PROVIDER: CloudProvider = CloudProvider::Azure;

/// The bundled roots and issuing CAs.
const BUNDLED: &str = include_str!("roots/azure-ca.pem");

/// Names the signing certificate may carry (or be a subdomain of): the
/// public, government, China and Germany clouds.
const METADATA_NAMES: [&str; 4] = [
    "metadata.azure.com",
    "metadata.azure.us",
    "metadata.azure.cn",
    "metadata.microsoftazure.de",
];

/// Hosts issuing CAs may be fetched from (and their subdomains).
const AIA_HOSTS: [&str; 2] = ["microsoft.com", "digicert.com"];
const AIA_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_AIA_CERT: usize = 16 * 1024;
const MAX_AIA_FETCHES: usize = 3;
const MAX_AIA_CACHE: usize = 64;

const MAX_DOCUMENT: usize = 32 * 1024;

/// `caIssuers` (1.3.6.1.5.5.7.48.2).
const CA_ISSUERS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];

pub struct Verifier {
    /// Self-signed certificates: the trust anchors.
    roots: Vec<Vec<u8>>,
    /// Bundled issuing CAs.
    intermediates: Vec<Vec<u8>>,
    /// Issuing CAs fetched by AIA URL.
    fetched: Mutex<HashMap<String, Vec<u8>>>,
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    encoding: Option<String>,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Content {
    nonce: String,
    vm_id: String,
    #[serde(default)]
    subscription_id: Option<String>,
    time_stamp: TimeStamp,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimeStamp {
    created_on: String,
    expires_on: String,
}

impl Verifier {
    pub fn bundled() -> Self {
        Self::from_pem(BUNDLED.as_bytes()).expect("the bundled Azure certificates parse")
    }

    /// Roots (self-signed) and issuing CAs from PEM.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CloudError> {
        let mut roots = Vec::new();
        let mut intermediates = Vec::new();
        for cert in super::pem_certificates(pem)? {
            let (_, parsed) = x509_parser::parse_x509_certificate(&cert)
                .map_err(|e| CloudError::Config(format!("invalid Azure certificate: {e}")))?;
            if parsed.subject().as_raw() == parsed.issuer().as_raw() {
                roots.push(cert);
            } else {
                intermediates.push(cert);
            }
        }
        if roots.is_empty() {
            return Err(CloudError::Config(
                "the Azure CA file holds no root (self-signed) certificate".into(),
            ));
        }
        Ok(Self {
            roots,
            intermediates,
            fetched: Mutex::new(HashMap::new()),
        })
    }

    /// Verify an IMDS attested-data response for `nonce`, at `now`.
    pub async fn verify(
        &self,
        document: &[u8],
        nonce: &str,
        now: u64,
    ) -> Result<CloudClaims, CloudError> {
        let malformed = |reason: String| CloudError::Malformed {
            provider: PROVIDER,
            reason,
        };
        if document.len() > MAX_DOCUMENT {
            return Err(malformed("document too large".into()));
        }
        let response: Response =
            serde_json::from_slice(document).map_err(|e| malformed(e.to_string()))?;
        if let Some(encoding) = &response.encoding
            && !encoding.eq_ignore_ascii_case("pkcs7")
        {
            return Err(malformed(format!("unsupported encoding '{encoding}'")));
        }
        let compact: String = response
            .signature
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let pkcs7 = base64::engine::general_purpose::STANDARD
            .decode(compact)
            .map_err(|e| malformed(format!("signature is not base64: {e}")))?;
        let signed = cms::parse(&pkcs7).map_err(|e| malformed(e.to_string()))?;
        let leaf = signed
            .certificates
            .iter()
            .copied()
            .find(|cert| signed.signer_for(cert).is_ok())
            .ok_or_else(|| CloudError::Untrusted {
                provider: PROVIDER,
                reason: "the document carries no signing certificate".into(),
            })?;
        let others: Vec<&[u8]> = signed
            .certificates
            .iter()
            .copied()
            .filter(|c| *c != leaf)
            .collect();
        self.verify_chain(leaf, &others, now).await?;
        check_metadata_name(leaf)?;
        signed
            .verify_signed_by(leaf)
            .map_err(|e| CloudError::Signature {
                provider: PROVIDER,
                reason: e.to_string(),
            })?;

        let content: Content =
            serde_json::from_slice(&signed.content).map_err(|e| malformed(e.to_string()))?;
        if content.nonce != nonce {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the document carries another join's nonce".into(),
            });
        }
        let created = parse_time(&content.time_stamp.created_on).ok_or_else(|| {
            malformed(format!(
                "invalid createdOn '{}'",
                content.time_stamp.created_on
            ))
        })?;
        let expires = parse_time(&content.time_stamp.expires_on).ok_or_else(|| {
            malformed(format!(
                "invalid expiresOn '{}'",
                content.time_stamp.expires_on
            ))
        })?;
        if created > now + MAX_SKEW_SECS || created + MAX_AGE_SECS < now {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the document was not made just now".into(),
            });
        }
        if expires + MAX_SKEW_SECS <= now {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the document has expired".into(),
            });
        }
        Ok(CloudClaims {
            provider: PROVIDER,
            instance_id: content.vm_id,
            account: content.subscription_id.filter(|s| !s.is_empty()),
            region: None,
            zone: None,
            launched_at: None,
        })
    }

    /// Check `leaf` chains to a trusted root for TLS server use, fetching
    /// missing issuing CAs from Microsoft or DigiCert.
    async fn verify_chain(
        &self,
        leaf: &[u8],
        carried: &[&[u8]],
        now: u64,
    ) -> Result<(), CloudError> {
        let untrusted = |reason: String| CloudError::Untrusted {
            provider: PROVIDER,
            reason,
        };
        let leaf_der = CertificateDer::from(leaf.to_vec());
        let parsed = rustls::server::ParsedCertificate::try_from(&leaf_der)
            .map_err(|e| untrusted(format!("invalid signing certificate: {e}")))?;
        let mut roots = rustls::RootCertStore::empty();
        for root in &self.roots {
            roots
                .add(CertificateDer::from(root.clone()))
                .map_err(|e| untrusted(format!("invalid trust root: {e}")))?;
        }
        let now = UnixTime::since_unix_epoch(Duration::from_secs(now));
        let algorithms = crate::tls::provider().signature_verification_algorithms.all;

        let mut intermediates: Vec<CertificateDer<'static>> = self
            .intermediates
            .iter()
            .chain(self.fetched.lock().await.values())
            .map(|c| CertificateDer::from(c.clone()))
            .chain(carried.iter().map(|c| CertificateDer::from(c.to_vec())))
            .collect();
        let mut tip = leaf.to_vec();
        for attempt in 0..=MAX_AIA_FETCHES {
            let result = rustls::client::verify_server_cert_signed_by_trust_anchor(
                &parsed,
                &roots,
                &intermediates,
                now,
                algorithms,
            );
            let error = match result {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            let unknown_issuer = matches!(
                error,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            );
            if !unknown_issuer || attempt == MAX_AIA_FETCHES {
                return Err(untrusted(format!(
                    "the signing certificate does not chain to a trusted root: {error}"
                )));
            }
            let Some(url) = ca_issuers_url(&tip) else {
                return Err(untrusted(format!(
                    "the signing certificate does not chain to a trusted root: {error}"
                )));
            };
            let issuer = self.fetch_issuer(&url).await?;
            if intermediates
                .iter()
                .any(|c| c.as_ref() == issuer.as_slice())
            {
                return Err(untrusted(format!(
                    "the signing certificate does not chain to a trusted root: {error}"
                )));
            }
            intermediates.push(CertificateDer::from(issuer.clone()));
            tip = issuer;
        }
        Err(untrusted("the certificate chain is too long".into()))
    }

    /// An issuing CA from an allowed AIA URL (cached).
    async fn fetch_issuer(&self, url: &str) -> Result<Vec<u8>, CloudError> {
        if let Some(cert) = self.fetched.lock().await.get(url) {
            return Ok(cert.clone());
        }
        if !aia_url_allowed(url) {
            return Err(CloudError::Untrusted {
                provider: PROVIDER,
                reason: format!(
                    "the issuing CA is not bundled and its URL {url} is not a Microsoft or DigiCert host"
                ),
            });
        }
        let body = crate::attestation::http::fetch(
            hyper::Method::GET,
            url,
            &[],
            AIA_TIMEOUT,
            MAX_AIA_CERT,
        )
        .await
        .map_err(|e| CloudError::Untrusted {
            provider: PROVIDER,
            reason: format!("cannot fetch the issuing CA: {e}"),
        })?;
        // AIA certificates are DER, occasionally PEM.
        let cert = match super::pem_certificates(&body) {
            Ok(mut pem) => pem.swap_remove(0),
            Err(_) => body.to_vec(),
        };
        x509_parser::parse_x509_certificate(&cert).map_err(|e| CloudError::Untrusted {
            provider: PROVIDER,
            reason: format!("the issuing CA from {url} is not a certificate: {e}"),
        })?;
        tracing::info!(%url, "Fetched an Azure issuing CA");
        let mut fetched = self.fetched.lock().await;
        if fetched.len() >= MAX_AIA_CACHE {
            fetched.clear();
        }
        fetched.insert(url.to_string(), cert.clone());
        Ok(cert)
    }
}

/// The `caIssuers` URL of a certificate's AIA extension.
fn ca_issuers_url(cert: &[u8]) -> Option<String> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).ok()?;
    parsed.extensions().iter().find_map(|ext| {
        let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() else {
            return None;
        };
        aia.accessdescs.iter().find_map(|desc| {
            if desc.access_method.as_bytes() != CA_ISSUERS {
                return None;
            }
            match &desc.access_location {
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            }
        })
    })
}

fn aia_url_allowed(url: &str) -> bool {
    let Ok(uri) = url.parse::<hyper::Uri>() else {
        return false;
    };
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return false;
    }
    let Some(host) = uri.host().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    AIA_HOSTS
        .iter()
        .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}")))
}

/// The signing certificate must name an Azure metadata host.
fn check_metadata_name(cert: &[u8]) -> Result<(), CloudError> {
    use x509_parser::extensions::GeneralName;
    let untrusted = |reason: String| CloudError::Untrusted {
        provider: PROVIDER,
        reason,
    };
    let (_, parsed) = x509_parser::parse_x509_certificate(cert)
        .map_err(|e| untrusted(format!("invalid signing certificate: {e}")))?;
    let names: Vec<String> = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(dns.to_ascii_lowercase()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let allowed = names.iter().any(|name| {
        METADATA_NAMES
            .iter()
            .any(|m| name == m || name.ends_with(&format!(".{m}")))
    });
    if allowed {
        Ok(())
    } else {
        Err(untrusted(format!(
            "the signing certificate is for {names:?}, not an Azure metadata host"
        )))
    }
}

/// `11/20/18 22:07:39 -0000` as Unix seconds.
fn parse_time(text: &str) -> Option<u64> {
    let (stamp, zone) = text.trim().rsplit_once(' ')?;
    if zone != "-0000" && zone != "+0000" {
        return None;
    }
    let (date, clock) = stamp.split_once(' ')?;
    let mut date = date.split('/').map(|p| p.parse::<u8>().ok());
    let mut clock = clock.split(':').map(|p| p.parse::<u8>().ok());
    let (Some(Some(month)), Some(Some(day)), Some(Some(year)), None) =
        (date.next(), date.next(), date.next(), date.next())
    else {
        return None;
    };
    let (Some(Some(hour)), Some(Some(minute)), Some(Some(second)), None) =
        (clock.next(), clock.next(), clock.next(), clock.next())
    else {
        return None;
    };
    super::epoch(2000 + i32::from(year), month, day, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::testing::{AzurePki, azure_content, azure_document};

    const NOW: u64 = 1_800_000_000;
    const NONCE: &str = "4821930576";
    const VM: &str = "02aab8a4-74ef-476e-8182-f6d2ba4166a6";
    const SUB: &str = "8d10da13-8125-4ba9-a717-bf7490507b3d";

    fn verifier(pki: &AzurePki) -> Verifier {
        Verifier::from_pem(pki.root.cert_pem().as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn a_signed_document_with_this_joins_nonce_yields_its_claims() {
        let pki = AzurePki::new();
        let doc = pki.document(NONCE, VM, SUB, NOW - 30);
        let claims = verifier(&pki).verify(&doc, NONCE, NOW).await.unwrap();
        assert_eq!(claims.instance_id, VM);
        assert_eq!(claims.account.as_deref(), Some(SUB));
        assert_eq!(claims.region, None);
    }

    #[tokio::test]
    async fn other_nonces_and_stale_documents_are_refused() {
        let pki = AzurePki::new();
        let doc = pki.document("1111111111", VM, SUB, NOW);
        assert!(matches!(
            verifier(&pki).verify(&doc, NONCE, NOW).await,
            Err(CloudError::Stale { .. })
        ));
        let old = pki.document(NONCE, VM, SUB, NOW - MAX_AGE_SECS - 10);
        assert!(matches!(
            verifier(&pki).verify(&old, NONCE, NOW).await,
            Err(CloudError::Stale { .. })
        ));
    }

    #[tokio::test]
    async fn untrusted_misnamed_and_tampered_documents_are_refused() {
        let pki = AzurePki::new();
        let other = AzurePki::new();
        let doc = other.document(NONCE, VM, SUB, NOW);
        assert!(matches!(
            verifier(&pki).verify(&doc, NONCE, NOW).await,
            Err(CloudError::Untrusted { .. })
        ));

        let (root, cert, key) = crate::attestation::testing::Signer::ca("Test Azure Root");
        let misnamed = AzurePki {
            leaf: crate::attestation::testing::Signer::leaf(&["metadata.example.com"], &cert, &key),
            root,
        };
        let doc = misnamed.document(NONCE, VM, SUB, NOW);
        let err = verifier(&misnamed)
            .verify(&doc, NONCE, NOW)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not an Azure metadata host"),
            "{err}"
        );

        // A document signed by the leaf over other content than it claims.
        let content = azure_content(NONCE, VM, SUB, NOW);
        let doc = azure_document(&pki.leaf, &content);
        let mut response: serde_json::Value = serde_json::from_slice(&doc).unwrap();
        let mut pkcs7 = base64::engine::general_purpose::STANDARD
            .decode(response["signature"].as_str().unwrap())
            .unwrap();
        let at = pkcs7
            .windows(VM.len())
            .position(|w| w == VM.as_bytes())
            .unwrap();
        pkcs7[at] ^= 1;
        response["signature"] = base64::engine::general_purpose::STANDARD
            .encode(pkcs7)
            .into();
        let tampered = serde_json::to_vec(&response).unwrap();
        assert!(matches!(
            verifier(&pki).verify(&tampered, NONCE, NOW).await,
            Err(CloudError::Signature { .. })
        ));

        assert!(matches!(
            verifier(&pki)
                .verify(b"{\"signature\":\"!!\"}", NONCE, NOW)
                .await,
            Err(CloudError::Malformed { .. })
        ));
    }

    #[test]
    fn azure_names_hosts_and_times() {
        assert_eq!(parse_time("11/20/18 22:07:39 -0000"), Some(1_542_751_659));
        assert_eq!(parse_time("2018-11-20 22:07:39"), None);
        assert!(aia_url_allowed(
            "http://www.microsoft.com/pkiops/certs/x.crt"
        ));
        assert!(aia_url_allowed(
            "http://cacerts.digicert.com/DigiCertGlobalRootG2.crt"
        ));
        assert!(!aia_url_allowed("http://evilmicrosoft.com/x.crt"));
        assert!(!aia_url_allowed("file:///etc/passwd"));
        let bundled = Verifier::bundled();
        assert!(bundled.roots.len() >= 5);
        assert!(!bundled.intermediates.is_empty());
    }
}
