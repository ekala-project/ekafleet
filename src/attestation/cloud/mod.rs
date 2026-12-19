//! Cloud instance identity for join tokens.
//!
//! A join token can be bound to one cloud instance ([`CloudBinding`]): the
//! cloud actuator binds the tokens of the VMs it creates, and operators can
//! bind tokens with `ekafleet token create --cloud`. The joining node then
//! sends the document its cloud's metadata service signs for it, and the
//! server checks the signature against the provider's trust roots
//! ([`CloudVerifier`]) and the claims against the binding before the
//! token is spent:
//!
//! - AWS: the `rsa2048` PKCS #7 instance identity document, signed by the
//!   region's certificate ([`aws`]);
//! - GCP: the instance identity token (`format=full`), an RS256 JWT for an
//!   audience naming this join ([`gcp`]);
//! - Azure: the attested data document, PKCS #7 signed by a
//!   `metadata.azure.com` certificate and carrying this join's nonce
//!   ([`azure`]).
//!
//! Replays: GCP and Azure documents name the server's per-join challenge;
//! an AWS document cannot, so it is accepted only for the instance the
//! token is bound to, the token is single-use, and for instances the
//! actuator launched the document must come from a launch after the token
//! was made.

pub mod aws;
pub mod azure;
pub mod gcp;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Clock skew tolerated on document timestamps.
pub const MAX_SKEW_SECS: u64 = 300;
/// How old a GCP token or Azure document may be.
pub const MAX_AGE_SECS: u64 = 600;

/// Why a cloud identity document was refused.
#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    #[error("unreadable {provider} identity document: {reason}")]
    Malformed {
        provider: CloudProvider,
        reason: String,
    },
    #[error("the {provider} identity document's signature does not verify: {reason}")]
    Signature {
        provider: CloudProvider,
        reason: String,
    },
    #[error("the {provider} identity document is not signed by a trusted {provider} key: {reason}")]
    Untrusted {
        provider: CloudProvider,
        reason: String,
    },
    #[error("the {provider} identity document is stale or replayed: {reason}")]
    Stale {
        provider: CloudProvider,
        reason: String,
    },
    #[error("could not fetch {provider} signing keys: {0}", provider = CloudProvider::Gcp)]
    Keys(String),
    #[error("invalid cloud trust configuration: {0}")]
    Config(String),
    #[error("invalid cloud binding: {0}")]
    Binding(String),
}

/// A cloud whose instance identity documents can be verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider {
    Aws,
    Gcp,
    Azure,
}

impl CloudProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Gcp => "gcp",
            Self::Azure => "azure",
        }
    }
}

impl std::fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CloudProvider {
    type Err = CloudError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aws" => Ok(Self::Aws),
            "gcp" => Ok(Self::Gcp),
            "azure" => Ok(Self::Azure),
            other => Err(CloudError::Binding(format!(
                "unknown cloud provider '{other}' (expected aws, gcp or azure)"
            ))),
        }
    }
}

/// The cloud instance a join token is bound to. Every field set must be
/// matched by the verified document.
///
/// What each field is, per provider:
///
/// | field         | AWS                | GCP                 | Azure            |
/// |---------------|--------------------|---------------------|------------------|
/// | `instance_id` | `instanceId`       | numeric instance id | `vmId`           |
/// | `account`     | `accountId`        | `project_id`        | `subscriptionId` |
/// | `region`      | `region`           | region of the zone  | -                |
/// | `zone`        | `availabilityZone` | `zone`              | -                |
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudBinding {
    pub provider: CloudProvider,
    /// `None` while the actuator has not learned the new instance's id;
    /// the token is unusable until it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The instance was launched after this time (Unix seconds): the
    /// actuator made the token first. A document from an earlier launch
    /// is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_after: Option<u64>,
}

impl CloudBinding {
    /// Check the fields suit the provider. `require_instance` refuses a
    /// binding with no instance id yet.
    pub fn validate(&self, require_instance: bool) -> Result<(), CloudError> {
        let fields = [
            ("instance id", &self.instance_id),
            ("account", &self.account),
            ("region", &self.region),
            ("zone", &self.zone),
        ];
        for (name, value) in fields {
            if let Some(value) = value
                && (value.is_empty()
                    || value.len() > 256
                    || !value.bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err(CloudError::Binding(format!(
                    "the {name} must be 1-256 printable characters"
                )));
            }
        }
        if require_instance && self.instance_id.is_none() {
            return Err(CloudError::Binding(
                "a cloud binding needs the instance id".into(),
            ));
        }
        if self.provider == CloudProvider::Azure && (self.region.is_some() || self.zone.is_some()) {
            return Err(CloudError::Binding(
                "Azure attested data names no region or zone; bind the vmId and subscription"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Whether verified `claims` satisfy this binding, or why not.
    pub fn matches(&self, claims: &CloudClaims) -> Result<(), String> {
        if claims.provider != self.provider {
            return Err(format!(
                "the join token is bound to a {} instance, not {}",
                self.provider, claims.provider
            ));
        }
        let Some(instance_id) = &self.instance_id else {
            return Err(
                "the join token's cloud instance is not recorded yet; retry shortly".into(),
            );
        };
        let checks = [
            ("instance", Some(instance_id), Some(&claims.instance_id)),
            ("account", self.account.as_ref(), claims.account.as_ref()),
            ("region", self.region.as_ref(), claims.region.as_ref()),
            ("zone", self.zone.as_ref(), claims.zone.as_ref()),
        ];
        for (what, bound, claimed) in checks {
            if let Some(bound) = bound
                && claimed != Some(bound)
            {
                tracing::warn!(
                    provider = %self.provider,
                    field = what,
                    bound = %bound,
                    presented = ?claimed,
                    "Cloud identity does not match the join token's binding"
                );
                return Err(format!(
                    "the {} identity document is for another {what} than the join token is bound to",
                    self.provider
                ));
            }
        }
        if let (Some(after), Some(launched)) = (self.launched_after, claims.launched_at)
            && launched + MAX_SKEW_SECS < after
        {
            return Err(format!(
                "the {} identity document predates the join token (an earlier launch)",
                self.provider
            ));
        }
        Ok(())
    }

    /// A short description for logs and the audit trail.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "{} instance {}",
            self.provider,
            self.instance_id.as_deref().unwrap_or("(pending)")
        );
        for (name, value) in [
            ("account", &self.account),
            ("region", &self.region),
            ("zone", &self.zone),
        ] {
            if let Some(value) = value {
                out.push_str(&format!(" {name}={value}"));
            }
        }
        out
    }
}

/// What a verified identity document says about the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudClaims {
    pub provider: CloudProvider,
    pub instance_id: String,
    pub account: Option<String>,
    pub region: Option<String>,
    pub zone: Option<String>,
    /// When the instance was (last) launched, if the document says.
    pub launched_at: Option<u64>,
}

/// The per-join values a document must carry, from the server's
/// challenge.
#[derive(Debug, Clone, Default)]
pub struct CloudChallenge {
    /// The Azure attested-data nonce (10 digits).
    pub nonce: String,
    /// The GCP identity token audience.
    pub audience: String,
}

/// Where the server's trust in cloud documents comes from. Unset fields
/// use the bundled defaults (Google's published keys for GCP).
#[derive(Debug, Clone, Default)]
pub struct CloudTrustConfig {
    /// PEM certificates of the AWS regions (replaces the bundled set).
    pub aws_certs: Option<PathBuf>,
    /// A JWKS file of Google's signing keys (instead of fetching them).
    pub gcp_jwks: Option<PathBuf>,
    /// PEM roots and intermediates for Azure attested data (replaces the
    /// bundled set).
    pub azure_ca: Option<PathBuf>,
}

/// Verifies cloud instance identity documents.
pub struct CloudVerifier {
    aws: aws::Verifier,
    gcp: gcp::Verifier,
    azure: azure::Verifier,
}

impl CloudVerifier {
    pub fn new(config: &CloudTrustConfig) -> Result<Self, CloudError> {
        let read = |path: &PathBuf| {
            std::fs::read(path)
                .map_err(|e| CloudError::Config(format!("cannot read {}: {e}", path.display())))
        };
        let aws = match &config.aws_certs {
            Some(path) => aws::Verifier::from_pem(&read(path)?)?,
            None => aws::Verifier::bundled(),
        };
        let gcp = match &config.gcp_jwks {
            Some(path) => gcp::Verifier::from_jwks(&read(path)?)?,
            None => gcp::Verifier::google(),
        };
        let azure = match &config.azure_ca {
            Some(path) => azure::Verifier::from_pem(&read(path)?)?,
            None => azure::Verifier::bundled(),
        };
        Ok(Self { aws, gcp, azure })
    }

    /// Verify `document` from `provider` for this join.
    pub async fn verify(
        &self,
        provider: CloudProvider,
        document: &[u8],
        challenge: &CloudChallenge,
    ) -> Result<CloudClaims, CloudError> {
        let now = unix_now();
        match provider {
            CloudProvider::Aws => self.aws.verify(document, now),
            CloudProvider::Gcp => self.gcp.verify(document, &challenge.audience, now).await,
            CloudProvider::Azure => self.azure.verify(document, &challenge.nonce, now).await,
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Unix seconds of a calendar date and time (UTC).
fn epoch(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<u64> {
    let month = time::Month::try_from(month).ok()?;
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let time = time::Time::from_hms(hour, minute, second).ok()?;
    u64::try_from(
        time::PrimitiveDateTime::new(date, time)
            .assume_utc()
            .unix_timestamp(),
    )
    .ok()
}

/// Read PEM `CERTIFICATE` blocks as DER.
fn pem_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, CloudError> {
    use rustls_pki_types::pem::PemObject;
    let certs = rustls_pki_types::CertificateDer::pem_slice_iter(pem)
        .map(|cert| {
            cert.map(|c| c.to_vec())
                .map_err(|e| CloudError::Config(format!("invalid PEM certificate: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(CloudError::Config("no PEM certificates found".into()));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> CloudClaims {
        CloudClaims {
            provider: CloudProvider::Aws,
            instance_id: "i-0abc".into(),
            account: Some("123456789012".into()),
            region: Some("us-east-1".into()),
            zone: Some("us-east-1a".into()),
            launched_at: Some(1_000_000),
        }
    }

    fn binding() -> CloudBinding {
        CloudBinding {
            provider: CloudProvider::Aws,
            instance_id: Some("i-0abc".into()),
            account: Some("123456789012".into()),
            region: Some("us-east-1".into()),
            zone: None,
            launched_after: None,
        }
    }

    #[test]
    fn every_bound_field_must_match() {
        binding().matches(&claims()).unwrap();
        let wrong_instance = CloudBinding {
            instance_id: Some("i-0def".into()),
            ..binding()
        };
        assert!(
            wrong_instance
                .matches(&claims())
                .unwrap_err()
                .contains("another instance")
        );
        let wrong_account = CloudBinding {
            account: Some("999".into()),
            ..binding()
        };
        assert!(
            wrong_account
                .matches(&claims())
                .unwrap_err()
                .contains("another account")
        );
        let unclaimed_zone = CloudBinding {
            zone: Some("us-east-1a".into()),
            ..binding()
        };
        let no_zone = CloudClaims {
            zone: None,
            ..claims()
        };
        assert!(unclaimed_zone.matches(&no_zone).is_err());
        let gcp = CloudBinding {
            provider: CloudProvider::Gcp,
            ..binding()
        };
        assert!(gcp.matches(&claims()).is_err());
    }

    #[test]
    fn pending_bindings_and_earlier_launches_are_refused() {
        let pending = CloudBinding {
            instance_id: None,
            ..binding()
        };
        assert!(
            pending
                .matches(&claims())
                .unwrap_err()
                .contains("not recorded yet")
        );
        let fresh = CloudBinding {
            launched_after: Some(1_000_000 + MAX_SKEW_SECS + 1),
            ..binding()
        };
        assert!(fresh.matches(&claims()).unwrap_err().contains("predates"));
        let within_skew = CloudBinding {
            launched_after: Some(1_000_000 + MAX_SKEW_SECS),
            ..binding()
        };
        within_skew.matches(&claims()).unwrap();
    }

    #[test]
    fn bindings_are_validated_per_provider() {
        binding().validate(true).unwrap();
        assert!(
            CloudBinding {
                instance_id: None,
                ..binding()
            }
            .validate(true)
            .is_err()
        );
        CloudBinding {
            instance_id: None,
            ..binding()
        }
        .validate(false)
        .unwrap();
        assert!(
            CloudBinding {
                account: Some(String::new()),
                ..binding()
            }
            .validate(true)
            .is_err()
        );
        assert!(
            CloudBinding {
                account: Some("a b".into()),
                ..binding()
            }
            .validate(true)
            .is_err()
        );
        let azure = CloudBinding {
            provider: CloudProvider::Azure,
            region: None,
            ..binding()
        };
        azure.validate(true).unwrap();
        assert!(
            CloudBinding {
                region: Some("eastus".into()),
                ..azure
            }
            .validate(true)
            .is_err()
        );
        assert_eq!("AWS".parse::<CloudProvider>().unwrap(), CloudProvider::Aws);
        assert!("ibm".parse::<CloudProvider>().is_err());
    }

    #[test]
    fn calendar_times_convert_to_unix_seconds() {
        assert_eq!(epoch(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(epoch(2016, 11, 19, 16, 32, 11), Some(1_479_573_131));
        assert_eq!(epoch(2016, 13, 1, 0, 0, 0), None);
    }
}
