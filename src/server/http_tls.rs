//! TLS for the REST API.
//!
//! On by default. The REST API presents an operator-provided certificate
//! when one is configured (from ACME or an organisation's CA, so browsers
//! and Prometheus can verify it by hostname), and the server SVID
//! otherwise. A configured certificate is reloaded when its files change,
//! so renewals need no restart; a reload that fails keeps the old one.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_util::sync::CancellationToken;

/// How often a configured certificate's files are checked for changes.
pub const RELOAD_CHECK: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum HttpTlsError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

/// How the REST API is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTls {
    /// Plain HTTP. Bearer tokens cross the network in the clear.
    Off,
    /// HTTPS with the server SVID, which verifies against the fleet CA
    /// under the name `ekafleet`.
    Svid,
    /// HTTPS with an operator-provided certificate chain and key (PEM).
    Files { cert: PathBuf, key: PathBuf },
}

impl HttpTls {
    /// From the server's flags: `enabled` with no files uses the SVID.
    /// Files without TLS is a mistake, not a request for plain HTTP.
    pub fn from_flags(
        enabled: bool,
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        match (enabled, cert, key) {
            (false, None, None) => Ok(Self::Off),
            (false, _, _) => {
                anyhow::bail!("--http-tls-cert/--http-tls-key are set but --http-tls is off")
            }
            (true, None, None) => Ok(Self::Svid),
            (true, Some(cert), Some(key)) => Ok(Self::Files { cert, key }),
            (true, _, _) => anyhow::bail!("--http-tls-cert and --http-tls-key go together"),
        }
    }
}

/// What a certificate was loaded from, to notice a change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    cert: (Option<SystemTime>, u64),
    key: (Option<SystemTime>, u64),
}

fn file_stamp(path: &Path) -> Result<(Option<SystemTime>, u64), HttpTlsError> {
    let meta = std::fs::metadata(path).map_err(|source| HttpTlsError::Read {
        path: path.to_owned(),
        source,
    })?;
    Ok((meta.modified().ok(), meta.len()))
}

fn read(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, HttpTlsError> {
    std::fs::read(path)
        .map(zeroize::Zeroizing::new)
        .map_err(|source| HttpTlsError::Read {
            path: path.to_owned(),
            source,
        })
}

fn invalid(path: &Path, reason: impl std::fmt::Display) -> HttpTlsError {
    HttpTlsError::Invalid {
        path: path.to_owned(),
        reason: reason.to_string(),
    }
}

/// Load a chain and its key, refusing a key that does not match the leaf.
fn load(cert: &Path, key: &Path) -> Result<(Arc<CertifiedKey>, Stamp), HttpTlsError> {
    // Stamp first: a write racing the read is then seen as a change on the
    // next check and loaded again.
    let stamp = Stamp {
        cert: file_stamp(cert)?,
        key: file_stamp(key)?,
    };
    let chain = crate::ca::pki::pem_certs(&mut read(cert)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(cert, e))?;
    if chain.is_empty() {
        return Err(invalid(cert, "no certificate"));
    }
    let private_key = crate::ca::pki::pem_private_key(&mut read(key)?.as_slice())
        .map_err(|e| invalid(key, e))?
        .ok_or_else(|| invalid(key, "no private key"))?;
    let signing_key = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(private_key)
        .map_err(|e| invalid(key, e))?;
    let certified = CertifiedKey::new(chain, signing_key);
    certified
        .keys_match()
        .map_err(|e| invalid(key, format!("does not match {}: {e}", cert.display())))?;
    Ok((Arc::new(certified), stamp))
}

struct Loaded {
    key: Arc<CertifiedKey>,
    stamp: Stamp,
}

/// An operator-provided certificate, reloaded when its files change.
#[derive(Clone)]
pub struct FileCertificate {
    cert: PathBuf,
    key: PathBuf,
    current: Arc<RwLock<Loaded>>,
}

impl std::fmt::Debug for FileCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileCertificate")
            .field("cert", &self.cert)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl FileCertificate {
    /// Load the certificate; a server does not start with a bad one.
    pub fn load(cert: PathBuf, key: PathBuf) -> Result<Self, HttpTlsError> {
        let (certified, stamp) = load(&cert, &key)?;
        Ok(Self {
            cert,
            key,
            current: Arc::new(RwLock::new(Loaded {
                key: certified,
                stamp,
            })),
        })
    }

    /// Reload if either file changed. Returns whether it did; on an error
    /// the current certificate stays.
    pub fn reload_if_changed(&self) -> Result<bool, HttpTlsError> {
        let stamp = Stamp {
            cert: file_stamp(&self.cert)?,
            key: file_stamp(&self.key)?,
        };
        {
            let current = self.current.read().unwrap_or_else(|e| e.into_inner());
            if current.stamp == stamp {
                return Ok(false);
            }
        }
        let (key, stamp) = load(&self.cert, &self.key)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Loaded { key, stamp };
        Ok(true)
    }

    /// Check for changes every `every` until `shutdown`.
    pub fn spawn_reload(&self, every: Duration, shutdown: CancellationToken) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {}
                }
                match this.reload_if_changed() {
                    Ok(true) => {
                        tracing::info!(cert = %this.cert.display(), "HTTP TLS certificate reloaded")
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!(
                        error = %e,
                        "HTTP TLS certificate changed but could not be loaded; keeping the current one"
                    ),
                }
            }
        });
    }
}

impl ResolvesServerCert for FileCertificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        Some(current.key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn leaf(c: &FileCertificate) -> Vec<u8> {
        let current = c.current.read().unwrap();
        current.key.cert[0].as_ref().to_vec()
    }

    #[test]
    fn flags_pick_the_certificate() {
        assert_eq!(
            HttpTls::from_flags(false, None, None).unwrap(),
            HttpTls::Off
        );
        assert_eq!(
            HttpTls::from_flags(true, None, None).unwrap(),
            HttpTls::Svid
        );
        assert_eq!(
            HttpTls::from_flags(true, Some("c".into()), Some("k".into())).unwrap(),
            HttpTls::Files {
                cert: "c".into(),
                key: "k".into()
            }
        );
        assert!(HttpTls::from_flags(true, Some("c".into()), None).is_err());
        assert!(HttpTls::from_flags(true, None, Some("k".into())).is_err());
        assert!(HttpTls::from_flags(false, Some("c".into()), Some("k".into())).is_err());
    }

    #[test]
    fn a_changed_certificate_is_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let (cert, key) = self_signed("one.example");
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let loaded = FileCertificate::load(cert_path.clone(), key_path.clone()).unwrap();
        let first = leaf(&loaded);
        assert!(!loaded.reload_if_changed().unwrap());

        let (cert, key) = self_signed("two.example.org");
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        assert!(loaded.reload_if_changed().unwrap());
        assert_ne!(leaf(&loaded), first);
    }

    #[test]
    fn a_bad_reload_keeps_the_current_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let (cert, key) = self_signed("one.example");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let loaded = FileCertificate::load(cert_path.clone(), key_path.clone()).unwrap();
        let first = leaf(&loaded);

        // A key from another certificate.
        let (_, other_key) = self_signed("other.example.org");
        std::fs::write(&key_path, other_key).unwrap();
        let err = loaded.reload_if_changed().unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        assert_eq!(leaf(&loaded), first);
    }

    #[test]
    fn a_mismatched_or_missing_certificate_is_refused_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        assert!(matches!(
            FileCertificate::load(cert_path.clone(), key_path.clone()),
            Err(HttpTlsError::Read { .. })
        ));
        let (cert, _) = self_signed("one.example");
        let (_, key) = self_signed("two.example");
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        assert!(FileCertificate::load(cert_path.clone(), key_path.clone()).is_err());
        std::fs::write(&cert_path, "not a certificate").unwrap();
        assert!(FileCertificate::load(cert_path, key_path).is_err());
    }
}
