//! The node's signed instance identity, from its cloud's metadata service.
//!
//! A join token bound to a cloud instance is redeemed with the document
//! the cloud signs for this instance, carrying what the server's join
//! challenge asked for:
//!
//! - AWS: the PKCS7 (RSA-2048) instance identity document, through an
//!   IMDSv2 session token;
//! - GCP: an instance identity token (`format=full`) for the challenge's
//!   audience;
//! - Azure: attested data with the challenge's nonce.

use std::time::Duration;

use crate::attestation::cloud::CloudProvider;
use crate::attestation::http::{encode_query, fetch};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DOCUMENT: usize = 32 * 1024;

const AWS_METADATA: &str = "http://169.254.169.254";
const GCP_METADATA: &str = "http://metadata.google.internal";
const AZURE_METADATA: &str = "http://169.254.169.254";

/// The identity document of this instance for `provider`, asking for
/// `audience` (GCP) or `nonce` (Azure). `base` replaces the metadata
/// service's address.
pub async fn fetch_document(
    provider: CloudProvider,
    audience: &str,
    nonce: &str,
    base: Option<&str>,
) -> Result<Vec<u8>, String> {
    let base = base
        .unwrap_or(match provider {
            CloudProvider::Aws => AWS_METADATA,
            CloudProvider::Gcp => GCP_METADATA,
            CloudProvider::Azure => AZURE_METADATA,
        })
        .trim_end_matches('/');
    let document = match provider {
        CloudProvider::Aws => {
            let session = fetch(
                hyper::Method::PUT,
                &format!("{base}/latest/api/token"),
                &[("X-aws-ec2-metadata-token-ttl-seconds", "60")],
                TIMEOUT,
                4096,
            )
            .await?;
            let session = std::str::from_utf8(&session)
                .map_err(|_| "the IMDSv2 session token is not text".to_string())?
                .trim()
                .to_string();
            fetch(
                hyper::Method::GET,
                &format!("{base}/latest/dynamic/instance-identity/rsa2048"),
                &[("X-aws-ec2-metadata-token", &session)],
                TIMEOUT,
                MAX_DOCUMENT,
            )
            .await?
        }
        CloudProvider::Gcp => {
            if audience.is_empty() {
                return Err("the join challenge named no GCP audience".into());
            }
            fetch(
                hyper::Method::GET,
                &format!(
                    "{base}/computeMetadata/v1/instance/service-accounts/default/identity\
                     ?audience={}&format=full",
                    encode_query(audience)
                ),
                &[("Metadata-Flavor", "Google")],
                TIMEOUT,
                MAX_DOCUMENT,
            )
            .await
            .map_err(|e| {
                format!("{e} (instance identity tokens need a service account on the VM)")
            })?
        }
        CloudProvider::Azure => {
            if nonce.is_empty() {
                return Err("the join challenge named no Azure nonce".into());
            }
            fetch(
                hyper::Method::GET,
                &format!(
                    "{base}/metadata/attested/document?api-version=2020-09-01&nonce={}",
                    encode_query(nonce)
                ),
                &[("Metadata", "true")],
                TIMEOUT,
                MAX_DOCUMENT,
            )
            .await?
        }
    };
    tracing::info!(%provider, bytes = document.len(), "Fetched the instance identity document");
    Ok(document.to_vec())
}
