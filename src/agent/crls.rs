//! The fleet's CRLs on the agent.
//!
//! The server pushes every intermediate's CRL over the control stream;
//! the agent persists them so a restarted agent enforces them before it
//! reconnects, and every verifier of fleet SVIDs here consults the shared
//! [`CrlSet`]: volume transfers (both ends), the WireGuard mesh's peer
//! adverts, the connection to the server, and (through the routes file)
//! the ingress proxy's client certificates.

use std::path::{Path, PathBuf};

use rustls_pki_types::CertificateDer;

use crate::ca::crl::{CrlSet, StoredCrl};

/// File in the agent's data directory holding the CRLs.
pub const CRLS_FILE: &str = "crls.json";

#[derive(Debug, thiserror::Error)]
pub enum CrlStoreError {
    #[error("CRL file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("CRL file {path}: {source}")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// The server revoked this node: it said so on the control stream, a CRL
/// it sent revokes the node SVID, or it refused a request as made with a
/// revoked certificate.
#[derive(Debug, thiserror::Error)]
#[error("this node's SVID is revoked")]
pub struct NodeRevoked;

/// Whether `e` is the server revoking this node, as authenticated by the
/// TLS session it arrived on.
pub fn is_revocation(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause.is::<NodeRevoked>()
            || cause.downcast_ref::<tonic::Status>().is_some_and(|status| {
                status.code() == tonic::Code::PermissionDenied
                    && status
                        .metadata()
                        .contains_key(crate::server::api::REVOKED_METADATA)
            })
    })
}

/// Whether a TLS handshake in `e` failed on the server's
/// `certificate_revoked` alert. Unauthenticated (a plaintext alert can be
/// injected early in a handshake), so it only prompts a re-join with a
/// join token the agent was given; it never discards the node SVID.
pub fn is_revoked_alert(e: &anyhow::Error) -> bool {
    const REVOKED: rustls::Error =
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRevoked);
    fn alert(cause: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(e) = cause.downcast_ref::<rustls::Error>() {
            return *e == REVOKED;
        }
        // io::Error hides its payload from `source()`; rustls reports an
        // alert it received earlier as its message only.
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && let Some(inner) = io.get_ref()
        {
            return alert(inner)
                || (io.kind() == std::io::ErrorKind::InvalidData
                    && inner.to_string() == REVOKED.to_string());
        }
        false
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(e.as_ref());
    while let Some(c) = cause {
        if alert(c) {
            return true;
        }
        cause = c.source();
    }
    false
}

/// The agent's CRLs: a [`CrlSet`] backed by [`CRLS_FILE`].
#[derive(Clone)]
pub struct AgentCrls {
    path: PathBuf,
    set: CrlSet,
    /// The fleet roots CRL issuers must chain to; without them (no CA
    /// configured) no CRL is accepted.
    roots: Vec<CertificateDer<'static>>,
}

impl AgentCrls {
    /// The CRLs persisted in `data_dir`, checked against the fleet CA
    /// bundle `ca_pem`. A missing file is an empty set; an unreadable one
    /// is logged and ignored (the server sends them again on connect).
    pub async fn load(data_dir: &Path, ca_pem: Option<&str>) -> Self {
        let crls = Self {
            path: data_dir.join(CRLS_FILE),
            set: CrlSet::new(),
            roots: ca_pem.map(crate::ca::crl::root_ders).unwrap_or_default(),
        };
        match crls.read().await {
            Ok(stored) if !stored.is_empty() => {
                crls.set.replace(&StoredCrl::to_lists(&stored), &crls.roots);
                tracing::info!(
                    crls = crls.set.snapshot().lists().len(),
                    "Loaded persisted CRLs"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "Ignoring unreadable persisted CRLs"),
        }
        crls
    }

    async fn read(&self) -> Result<Vec<StoredCrl>, CrlStoreError> {
        match tokio::fs::read(&self.path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|source| CrlStoreError::Parse {
                path: self.path.clone(),
                source,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(source) => Err(CrlStoreError::Io {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// The set the verifiers enforce.
    pub fn set(&self) -> &CrlSet {
        &self.set
    }

    /// Replace the CRLs with `lists` (CRL DER, issuer certificate DER),
    /// keeping those that verify, and persist them. Returns whether the
    /// set changed.
    pub async fn update(&self, lists: &[(Vec<u8>, Vec<u8>)]) -> Result<bool, CrlStoreError> {
        if !self.set.replace(lists, &self.roots) {
            return Ok(false);
        }
        let stored = StoredCrl::from_lists(&self.set.snapshot().lists());
        let json = serde_json::to_vec_pretty(&stored).map_err(|source| CrlStoreError::Parse {
            path: self.path.clone(),
            source,
        })?;
        crate::fsutil::write_atomic(&self.path, &json, 0o644)
            .await
            .map_err(|source| CrlStoreError::Io {
                path: self.path.clone(),
                source,
            })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::crl::{CRL_VALIDITY, RevokedSerial};

    #[test]
    fn revocation_is_told_apart_from_other_failures() {
        assert!(is_revocation(
            &anyhow::Error::from(NodeRevoked).context("session")
        ));
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(
            crate::server::api::REVOKED_METADATA,
            tonic::metadata::MetadataValue::from_static("1"),
        );
        let revoked = tonic::Status::with_metadata(
            tonic::Code::PermissionDenied,
            "the certificate is revoked",
            metadata,
        );
        assert!(is_revocation(
            &anyhow::Error::from(revoked).context("stream")
        ));
        // Other refusals are not revocations.
        assert!(!is_revocation(&anyhow::Error::from(
            tonic::Status::permission_denied("not an agent")
        )));
        assert!(!is_revocation(&anyhow::anyhow!("server stream ended")));

        let alert = |description| {
            anyhow::Error::from(std::io::Error::other(rustls::Error::AlertReceived(
                description,
            )))
            .context("connecting")
        };
        assert!(is_revoked_alert(&alert(
            rustls::AlertDescription::CertificateRevoked
        )));
        assert!(!is_revoked_alert(&alert(
            rustls::AlertDescription::BadCertificate
        )));
        // As rustls reports an alert received earlier in the connection.
        let reported = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "received fatal alert: CertificateRevoked",
        );
        assert!(is_revoked_alert(&anyhow::Error::from(reported)));
        // An alert is never taken for an authenticated revocation.
        assert!(!is_revocation(&alert(
            rustls::AlertDescription::CertificateRevoked
        )));
    }

    #[tokio::test]
    async fn crls_persist_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let ca = crate::ca::root::RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let root = ca.root_certificate_pem().await.unwrap();
        let signed = ca
            .sign_crls(
                &[RevokedSerial {
                    serial: "0a".into(),
                    revoked_at: 1,
                }],
                CRL_VALIDITY,
            )
            .await
            .unwrap();
        let lists: Vec<_> = signed
            .iter()
            .map(|c| (c.crl_der.clone(), c.issuer_cert_der.clone()))
            .collect();

        let crls = AgentCrls::load(dir.path(), Some(&root)).await;
        assert!(crls.set().snapshot().is_empty());
        assert!(crls.update(&lists).await.unwrap());
        assert!(!crls.update(&lists).await.unwrap());

        let restarted = AgentCrls::load(dir.path(), Some(&root)).await;
        assert_eq!(restarted.set().snapshot().lists(), lists);

        // Without the fleet CA nothing is trusted.
        let unanchored = AgentCrls::load(dir.path(), None).await;
        assert!(unanchored.set().snapshot().is_empty());
        // A corrupt file is ignored.
        tokio::fs::write(dir.path().join(CRLS_FILE), b"{")
            .await
            .unwrap();
        assert!(
            AgentCrls::load(dir.path(), Some(&root))
                .await
                .set()
                .snapshot()
                .is_empty()
        );
    }
}
